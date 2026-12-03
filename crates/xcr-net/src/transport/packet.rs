// SPDX-License-Identifier: Apache-2.0

//! The `XQ01` packet header and its encoding.

use crate::WireFrame;
use crate::transport::{
    FLAG_ACK_ONLY, FLAG_DATAGRAM_1RTT, FLAG_RELIABLE, FLAG_SACK, HEADER_LEN, QUIC_UDP_MAGIC,
    SACK_EXT_LEN, VALID_FLAGS_MASK,
};

#[inline]
pub(crate) fn write_quic_header(
    out: &mut Vec<u8>,
    mut flags: u8,
    connection_id: u64,
    packet_number: u64,
    ack_largest: u64,
    sack_bitmask: u64,
) {
    if sack_bitmask != 0 {
        flags |= FLAG_SACK;
    }
    out.extend_from_slice(&QUIC_UDP_MAGIC);
    out.push(flags);
    out.extend_from_slice(&connection_id.to_le_bytes());
    out.extend_from_slice(&packet_number.to_le_bytes());
    out.extend_from_slice(&ack_largest.to_le_bytes());
    if (flags & FLAG_SACK) != 0 {
        out.extend_from_slice(&sack_bitmask.to_le_bytes());
    }
}

/// Decoded QUIC-style UDP transport packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicPacket {
    pub connection_id: u64,
    pub packet_number: u64,
    /// Highest contiguous reliable packet sequence number received from the peer (`1..=ack_largest`).
    pub ack_largest: u64,
    /// Selective ACK bitmask where bit `k` (`0..64`) acknowledges out-of-order reliable packet
    /// `ack_largest + 2 + k`.
    pub sack_bitmask: u64,
    pub reliable: bool,
    pub frame: Option<WireFrame>, // `None` for pure standalone ACK packets
}

impl QuicPacket {
    pub fn encode(&self, flags: u8) -> Vec<u8> {
        let frame_cap = self.frame.as_ref().map_or(0, |f| 18 + f.payload.len());
        let mut out = Vec::with_capacity(HEADER_LEN + SACK_EXT_LEN + frame_cap);
        write_quic_header(
            &mut out,
            flags,
            self.connection_id,
            self.packet_number,
            self.ack_largest,
            self.sack_bitmask,
        );
        if let Some(f) = &self.frame {
            WireFrame::encode_raw_into(f.channel, &f.payload, &mut out);
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Option<(u8, Self)> {
        if raw.len() < HEADER_LEN || raw[0..4] != QUIC_UDP_MAGIC {
            return None;
        }
        let flags = raw[4];
        if (flags & !VALID_FLAGS_MASK) != 0 {
            return None;
        }
        let mode_bits = flags & (FLAG_DATAGRAM_1RTT | FLAG_RELIABLE | FLAG_ACK_ONLY);
        if mode_bits.count_ones() != 1 {
            return None;
        }

        let connection_id = u64::from_le_bytes(raw[5..13].try_into().ok()?);
        let packet_number = u64::from_le_bytes(raw[13..21].try_into().ok()?);
        let ack_largest = u64::from_le_bytes(raw[21..29].try_into().ok()?);
        if (flags & FLAG_RELIABLE) != 0 && packet_number == 0 {
            return None;
        }

        let (hdr_end, sack_bitmask) = if (flags & FLAG_SACK) != 0 {
            if raw.len() < HEADER_LEN + SACK_EXT_LEN {
                return None;
            }
            let mask =
                u64::from_le_bytes(raw[HEADER_LEN..HEADER_LEN + SACK_EXT_LEN].try_into().ok()?);
            (HEADER_LEN + SACK_EXT_LEN, mask)
        } else {
            (HEADER_LEN, 0u64)
        };

        let frame = if (flags & FLAG_ACK_ONLY) != 0 {
            if raw.len() != hdr_end {
                return None;
            }
            None
        } else {
            Some(WireFrame::decode(&raw[hdr_end..])?)
        };

        Some((
            flags,
            Self {
                connection_id,
                packet_number,
                ack_largest,
                sack_bitmask,
                reliable: (flags & FLAG_RELIABLE) != 0,
                frame,
            },
        ))
    }
}
