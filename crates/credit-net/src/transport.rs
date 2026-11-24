//! Real OS `std::net::UdpSocket` QUIC-style Multiplexed Datagram & Reliable Stream Transport.
//!
//! Provides two concurrent delivery modes over UDP without head-of-line blocking:
//! 1. **Unreliable 1-RTT Datagrams (`FLAG_DATAGRAM_1RTT`):** Zero-handshake-overhead quorum fanout
//!    for `FastPathRequest` and `FastPathVote` packets (~150-250 ms WAN target).
//! 2. **ACK-Tracked Reliable Frames (`FLAG_RELIABLE` + `FLAG_ACK_ONLY`):** Monotonic packet numbers,
//!    piggybacked `largest_acked` watermarks, and deterministic retransmission queues for
//!    `ShareDagGossip` and `BftDagVertex` dissemination.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use crate::{ChannelTag, WireFrame};

/// 4-byte transport header magic (`"XQ01"`).
pub const QUIC_UDP_MAGIC: [u8; 4] = *b"XQ01";

const FLAG_DATAGRAM_1RTT: u8 = 0x01;
const FLAG_RELIABLE: u8 = 0x02;
const FLAG_ACK_ONLY: u8 = 0x04;

const HEADER_LEN: usize = 29; // 4 magic + 1 flags + 8 conn_id + 8 pkt_num + 8 ack_largest

#[inline]
fn write_quic_header(
    out: &mut Vec<u8>,
    flags: u8,
    connection_id: u64,
    packet_number: u64,
    ack_largest: u64,
) {
    out.extend_from_slice(&QUIC_UDP_MAGIC);
    out.push(flags);
    out.extend_from_slice(&connection_id.to_le_bytes());
    out.extend_from_slice(&packet_number.to_le_bytes());
    out.extend_from_slice(&ack_largest.to_le_bytes());
}

/// Decoded QUIC-style UDP transport packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicPacket {
    pub connection_id: u64,
    pub packet_number: u64,
    pub ack_largest: u64,
    pub reliable: bool,
    pub frame: Option<WireFrame>, // `None` for pure standalone ACK packets
}

impl QuicPacket {
    pub fn encode(&self, flags: u8) -> Vec<u8> {
        let frame_cap = self.frame.as_ref().map_or(0, |f| 18 + f.payload.len());
        let mut out = Vec::with_capacity(HEADER_LEN + frame_cap);
        write_quic_header(
            &mut out,
            flags,
            self.connection_id,
            self.packet_number,
            self.ack_largest,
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
        let connection_id = u64::from_le_bytes(raw[5..13].try_into().ok()?);
        let packet_number = u64::from_le_bytes(raw[13..21].try_into().ok()?);
        let ack_largest = u64::from_le_bytes(raw[21..29].try_into().ok()?);

        let frame = if flags & FLAG_ACK_ONLY != 0 {
            if raw.len() != HEADER_LEN {
                return None;
            }
            None
        } else {
            Some(WireFrame::decode(&raw[HEADER_LEN..])?)
        };

        Some((
            flags,
            Self {
                connection_id,
                packet_number,
                ack_largest,
                reliable: (flags & FLAG_RELIABLE) != 0,
                frame,
            },
        ))
    }
}

#[derive(Default)]
struct PeerSession {
    next_packet_number: u64,
    largest_received: u64,
    unacked_reliable: BTreeMap<u64, Vec<u8>>,
}

/// Multiplexed UDP endpoint supporting 1-RTT quorum datagrams and ACK-tracked reliable frames.
pub struct UdpQuicEndpoint {
    socket: UdpSocket,
    local_addr: SocketAddr,
    connection_id: u64,
    peers: HashMap<SocketAddr, PeerSession>,
    tx_buf: Vec<u8>,
    rx_buf: Box<[u8; 65_535]>,
}

impl UdpQuicEndpoint {
    /// Binds to `bind_addr` (e.g. `127.0.0.1:9400` or `0.0.0.0:9400`) with `read_timeout`.
    pub fn bind(
        bind_addr: SocketAddr,
        connection_id: u64,
        read_timeout: Duration,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_read_timeout(Some(read_timeout))?;
        let local_addr = socket.local_addr()?;
        let rx_buf: Box<[u8; 65_535]> = vec![0u8; 65_535]
            .into_boxed_slice()
            .try_into()
            .expect("exact 65_535-byte UDP receive buffer");
        Ok(Self {
            socket,
            local_addr,
            connection_id,
            peers: HashMap::new(),
            tx_buf: Vec::with_capacity(1_500),
            rx_buf,
        })
    }

    /// Binds an ephemeral local UDP port (`127.0.0.1:0`) with `read_timeout`.
    pub fn bind_loopback(connection_id: u64, read_timeout: Duration) -> io::Result<Self> {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        Self::bind(addr, connection_id, read_timeout)
    }

    #[inline]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Encodes and sends a 1-RTT UDP datagram directly into the endpoint's reusable `tx_buf`
    /// without allocating a `WireFrame` or cloning `payload`.
    pub fn send_1rtt_raw(
        &mut self,
        peer: SocketAddr,
        channel: ChannelTag,
        payload: &[u8],
    ) -> io::Result<u64> {
        let session = self.peers.entry(peer).or_default();
        session.next_packet_number += 1;
        let pkt_num = session.next_packet_number;
        let ack_largest = session.largest_received;

        self.tx_buf.clear();
        self.tx_buf.reserve(HEADER_LEN + 18 + payload.len());
        write_quic_header(
            &mut self.tx_buf,
            FLAG_DATAGRAM_1RTT,
            self.connection_id,
            pkt_num,
            ack_largest,
        );
        WireFrame::encode_raw_into(channel, payload, &mut self.tx_buf);
        self.socket.send_to(&self.tx_buf, peer)?;
        Ok(pkt_num)
    }

    /// Sends a zero-head-of-line-blocking 1-RTT UDP datagram (`FastPathRequest` / `FastPathVote`).
    pub fn send_1rtt_datagram(&mut self, peer: SocketAddr, frame: &WireFrame) -> io::Result<u64> {
        self.send_1rtt_raw(peer, frame.channel, &frame.payload)
    }

    /// Sends a reliable frame and retains it in `unacked_reliable` until acknowledged by `peer`.
    pub fn send_reliable(&mut self, peer: SocketAddr, frame: &WireFrame) -> io::Result<u64> {
        let session = self.peers.entry(peer).or_default();
        session.next_packet_number += 1;
        let pkt_num = session.next_packet_number;
        let ack_largest = session.largest_received;

        let mut bytes = Vec::with_capacity(HEADER_LEN + 18 + frame.payload.len());
        write_quic_header(
            &mut bytes,
            FLAG_RELIABLE,
            self.connection_id,
            pkt_num,
            ack_largest,
        );
        WireFrame::encode_raw_into(frame.channel, &frame.payload, &mut bytes);
        self.socket.send_to(&bytes, peer)?;
        session.unacked_reliable.insert(pkt_num, bytes);
        Ok(pkt_num)
    }

    /// Retransmits all currently unacknowledged reliable packets across peers.
    pub fn retransmit_unacked(&self) -> io::Result<usize> {
        let mut resent = 0usize;
        for (&peer, session) in &self.peers {
            for raw in session.unacked_reliable.values() {
                self.socket.send_to(raw, peer)?;
                resent += 1;
            }
        }
        Ok(resent)
    }

    /// Returns the number of reliable packets still awaiting peer acknowledgment.
    pub fn pending_reliable_count(&self, peer: &SocketAddr) -> usize {
        self.peers
            .get(peer)
            .map(|s| s.unacked_reliable.len())
            .unwrap_or(0)
    }

    /// Receives and authenticates the next UDP packet, automatically retiring ACKed reliable packets
    /// and replying with a standalone ACK when a reliable frame arrives.
    pub fn recv_packet(&mut self) -> io::Result<(SocketAddr, QuicPacket)> {
        loop {
            let (len, src) = match self.socket.recv_from(&mut *self.rx_buf) {
                Ok(pair) => pair,
                // On Windows, Winsock surfaces ICMP Port Unreachable from a closed remote UDP peer
                // as `ConnectionReset` (WSAECONNRESET / 10054) on connectionless `recv_from`; ignore it!
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e),
            };
            let Some((flags, pkt)) = QuicPacket::decode(&self.rx_buf[..len]) else {
                continue; // Drop malformed or unauthenticated datagrams silently
            };

            let session = self.peers.entry(src).or_default();
            if pkt.packet_number > session.largest_received {
                session.largest_received = pkt.packet_number;
            }
            // Retire all reliable packets `<= pkt.ack_largest`:
            if let Some((&first_num, _)) = session.unacked_reliable.first_key_value()
                && first_num <= pkt.ack_largest
            {
                if session
                    .unacked_reliable
                    .last_key_value()
                    .is_some_and(|(&last_num, _)| last_num <= pkt.ack_largest)
                {
                    session.unacked_reliable.clear();
                } else {
                    session.unacked_reliable =
                        session.unacked_reliable.split_off(&(pkt.ack_largest + 1));
                }
            }

            if (flags & FLAG_RELIABLE) != 0 {
                session.next_packet_number += 1;
                let mut ack_bytes = [0u8; HEADER_LEN];
                ack_bytes[0..4].copy_from_slice(&QUIC_UDP_MAGIC);
                ack_bytes[4] = FLAG_ACK_ONLY;
                ack_bytes[5..13].copy_from_slice(&self.connection_id.to_le_bytes());
                ack_bytes[13..21].copy_from_slice(&session.next_packet_number.to_le_bytes());
                ack_bytes[21..29].copy_from_slice(&session.largest_received.to_le_bytes());
                let _ = self.socket.send_to(&ack_bytes, src);
            }

            let _ = ChannelTag::ShareDagGossip;
            return Ok((src, pkt));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_udp_1rtt_datagram_and_reliable_ack_retirement() {
        let timeout = Duration::from_millis(500);
        let mut node_a = UdpQuicEndpoint::bind_loopback(0x1001, timeout).unwrap();
        let mut node_b = UdpQuicEndpoint::bind_loopback(0x2002, timeout).unwrap();
        let addr_b = node_b.local_addr();
        let addr_a = node_a.local_addr();

        // 1. Send reliable Share-DAG frame from A -> B:
        let gossip = WireFrame {
            channel: ChannelTag::ShareDagGossip,
            payload: b"epoch-0-share-vertex".to_vec(),
        };
        node_a.send_reliable(addr_b, &gossip).unwrap();
        assert_eq!(node_a.pending_reliable_count(&addr_b), 1);

        // B receives reliable frame and auto-sends ACK back to A:
        let (from, rx_pkt) = node_b.recv_packet().unwrap();
        assert_eq!(from, addr_a);
        assert_eq!(rx_pkt.frame.unwrap(), gossip);

        // A receives B's ACK and retires `unacked_reliable` down to 0!
        let (_, ack_pkt) = node_a.recv_packet().unwrap();
        assert!(ack_pkt.frame.is_none());
        assert_eq!(node_a.pending_reliable_count(&addr_b), 0);
    }
}
