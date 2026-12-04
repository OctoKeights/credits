// SPDX-License-Identifier: Apache-2.0

//! Transport tests over real loopback UDP sockets.

use super::session::{PeerSession, UnackedReliableFrame};
use super::*;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::{ChannelTag, WireFrame};

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

#[test]
fn hybrid_sized_frames_cross_real_udp_as_fragments_and_ack_once() {
    let timeout = Duration::from_millis(500);
    let mut a = UdpQuicEndpoint::bind_loopback(0x1001, timeout).unwrap();
    let mut b = UdpQuicEndpoint::bind_loopback(0x2002, timeout).unwrap();
    let (addr_a, addr_b) = (a.local_addr(), b.local_addr());

    // A first hybrid spend (~5.4 KB signature) and a 40 KB reliable frame.
    for (reliable, size) in [(false, 5_600usize), (true, 40_000)] {
        let frame = WireFrame {
            channel: ChannelTag::ShareDagGossip,
            payload: (0..size).map(|i| (i % 251) as u8).collect(),
        };
        if reliable {
            a.send_reliable(addr_b, &frame).unwrap();
        } else {
            a.send_1rtt_datagram(addr_b, &frame).unwrap();
        }
        let (from, pkt) = b.recv_packet().unwrap();
        assert_eq!(from, addr_a);
        assert_eq!(pkt.reliable, reliable);
        assert_eq!(pkt.frame.unwrap(), frame);
    }
    // The reliable frame is acknowledged as one packet.
    assert_eq!(a.pending_reliable_count(&addr_b), 1);
    let (_, ack) = a.recv_packet().unwrap();
    assert!(ack.frame.is_none());
    assert_eq!(a.pending_reliable_count(&addr_b), 0);
    assert_eq!(b.reassembler.pending_count(), 0);
}

#[test]
fn fragments_reassemble_out_of_order_with_duplicates() {
    let packet: Vec<u8> = (0..9_000u32).map(|i| (i * 7) as u8).collect();
    let frags = fragment_packet(42, &packet).unwrap();
    assert_eq!(frags.len(), packet.len().div_ceil(FRAG_CHUNK_BYTES));
    assert!(frags.iter().all(|f| f.len() <= MAX_DATAGRAM_BYTES));

    let mut r = Reassembler::default();
    let now = Instant::now();
    let mut order: Vec<usize> = (0..frags.len()).rev().collect();
    order.insert(2, 0); // a duplicate of the final-to-arrive fragment
    let mut out = None;
    for &i in &order {
        out = r.absorb(addr(1), false, &frags[i], now).or(out);
    }
    assert_eq!(out.as_deref(), Some(&packet[..]));
    // The duplicate that arrived after completion opens a stale entry, which simply expires.
    assert_eq!(r.pending_count(), 1);
    r.clear();

    // The same message id from another sender is kept apart.
    let other = fragment_packet(42, &[9u8; 3_000]).unwrap();
    assert!(r.absorb(addr(2), false, &other[0], now).is_none());
    assert!(r.absorb(addr(1), false, &frags[0], now).is_none());
    assert_eq!(r.pending_count(), 2);
}

#[test]
fn small_packets_are_not_fragmented_and_oversized_ones_are_refused() {
    let small = vec![1u8; MAX_DATAGRAM_BYTES];
    assert_eq!(fragment_packet(1, &small).unwrap(), vec![small]);
    assert!(fragment_packet(1, &vec![0u8; MAX_FRAGMENTED_PACKET_BYTES + 1]).is_err());
    assert!(fragment_packet(1, &vec![0u8; MAX_FRAGMENTED_PACKET_BYTES]).is_ok());
}

#[test]
fn malformed_fragments_are_ignored() {
    let frags = fragment_packet(7, &[5u8; 4_000]).unwrap();
    let now = Instant::now();
    let mut r = Reassembler::default();
    let mut bad_count = frags[0].clone();
    bad_count[14..16].copy_from_slice(&(MAX_FRAGMENTS as u16 + 1).to_le_bytes());
    let mut bad_index = frags[0].clone();
    bad_index[12..14].copy_from_slice(&9u16.to_le_bytes());
    let mut short_middle = frags[1].clone();
    short_middle.truncate(FRAG_HEADER_LEN + 10);
    for f in [
        &bad_count,
        &bad_index,
        &short_middle,
        &frags[0][..FRAG_HEADER_LEN].to_vec(),
    ] {
        assert!(r.absorb(addr(1), false, f, now).is_none());
    }
    assert_eq!(r.pending_count(), 0);

    // A fragment claiming a different count than its message's first fragment is dropped.
    assert!(r.absorb(addr(1), false, &frags[0], now).is_none());
    let mut wrong_count = frags[1].clone();
    wrong_count[14..16].copy_from_slice(&9u16.to_le_bytes());
    assert!(r.absorb(addr(1), false, &wrong_count, now).is_none());
    assert!(r.absorb(addr(1), false, &frags[1], now).is_none());
    let (last, middle) = frags[2..].split_last().unwrap();
    for f in middle {
        assert!(r.absorb(addr(1), false, f, now).is_none());
    }
    assert_eq!(
        r.absorb(addr(1), false, last, now).as_deref(),
        Some(&[5u8; 4_000][..])
    );
}

#[test]
fn incomplete_reassemblies_are_bounded_and_expire() {
    let now = Instant::now();
    let mut r = Reassembler::default();
    // One flooding sender can hold at most MAX_PENDING_PER_PEER messages.
    for id in 0..100u64 {
        let f = fragment_packet(id, &[0u8; 3_000]).unwrap();
        r.absorb(addr(1), false, &f[0], now);
    }
    assert_eq!(r.pending_count(), MAX_PENDING_PER_PEER);
    // Many senders together are capped at MAX_PENDING_REASSEMBLIES.
    for port in 2..200u16 {
        let f = fragment_packet(1, &[0u8; 3_000]).unwrap();
        r.absorb(addr(port), false, &f[0], now);
    }
    assert_eq!(r.pending_count(), MAX_PENDING_REASSEMBLIES);
    // Stale entries are dropped once the timeout passes.
    let later = now + REASSEMBLY_TIMEOUT + Duration::from_millis(1);
    let f = fragment_packet(999, &[0u8; 3_000]).unwrap();
    r.absorb(addr(500), false, &f[0], later);
    assert_eq!(r.pending_count(), 1);
}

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

#[test]
fn dropped_reliable_packet_never_evicted_by_1rtt_or_subsequent_reliable_until_retransmitted() {
    let timeout = Duration::from_millis(200);
    let mut node_a = UdpQuicEndpoint::bind_loopback(0xa11ce, timeout).unwrap();
    let mut node_b = UdpQuicEndpoint::bind_loopback(0xb0b02, timeout).unwrap();
    let addr_a = node_a.local_addr();
    let addr_b = node_b.local_addr();

    // Establish bilateral connection IDs with an initial 1-RTT ping so `remote_connection_id` is locked:
    let warmup = WireFrame {
        channel: ChannelTag::FastPathRequest,
        payload: b"warmup".to_vec(),
    };
    node_b.send_1rtt_datagram(addr_a, &warmup).unwrap();
    let (_, rx_warm) = node_a.recv_packet().unwrap();
    assert_eq!(rx_warm.frame.unwrap(), warmup);

    // Packet #1 (reliable seq = 1): send to a blackhole sink port so it is DROPPED on the wire,
    // then transplant its `unacked_reliable` state onto `addr_b` (simulating a dropped UDP datagram!):
    let rel_1 = WireFrame {
        channel: ChannelTag::BftDagVertex,
        payload: b"reliable-vertex-1-dropped".to_vec(),
    };
    let rel_2_1rtt = WireFrame {
        channel: ChannelTag::FastPathVote,
        payload: b"unreliable-1rtt-packet-2".to_vec(),
    };
    let rel_3 = WireFrame {
        channel: ChannelTag::BftDagVertex,
        payload: b"reliable-vertex-2-delivered-out-of-order".to_vec(),
    };

    // Stage reliable seq #1 in `node_a`'s session for `addr_b` without delivering to `node_b`:
    {
        let sess_a = node_a.peers.get_mut(&addr_b).unwrap();
        sess_a.next_reliable_seq = 1;
        sess_a.unacked_reliable.insert(
            1,
            UnackedReliableFrame {
                encoded_frame: rel_1.encode(),
                retries: 0,
            },
        );
    }
    assert_eq!(node_a.pending_reliable_count(&addr_b), 1);

    // Packet #2: 1-RTT unreliable datagram delivered A -> B (and B sends a 1-RTT reply back to A):
    node_a.send_1rtt_datagram(addr_b, &rel_2_1rtt).unwrap();
    let (from, pkt2) = node_b.recv_packet().unwrap();
    assert_eq!(from, addr_a);
    assert!(!pkt2.reliable);
    assert_eq!(pkt2.frame.unwrap(), rel_2_1rtt);

    node_b.send_1rtt_datagram(addr_a, &warmup).unwrap();
    let _ = node_a.recv_packet().unwrap();
    // Reliable #1 MUST still be unacknowledged!
    assert_eq!(node_a.pending_reliable_count(&addr_b), 1);

    // Packet #3: Subsequent reliable frame (`reliable_seq = 2`) delivered A -> B while #1 is still missing!
    let seq2 = node_a.send_reliable(addr_b, &rel_3).unwrap();
    assert_eq!(seq2, 2);
    assert_eq!(node_a.pending_reliable_count(&addr_b), 2);

    let (_, pkt3) = node_b.recv_packet().unwrap();
    assert!(pkt3.reliable);
    assert_eq!(pkt3.packet_number, 2);
    assert_eq!(pkt3.frame.unwrap(), rel_3);

    // Node B auto-sends ACK with `ack_largest = 0` and SACK bit 0 (`seq = 2`) set!
    let (_, sack_pkt) = node_a.recv_packet().unwrap();
    assert!(sack_pkt.frame.is_none());
    assert_eq!(sack_pkt.ack_largest, 0);
    assert_eq!(sack_pkt.sack_bitmask, 0x01);

    // Reliable #2 was selectively ACKed, while dropped reliable #1 MUST REMAIN in `unacked_reliable`!
    assert_eq!(node_a.pending_reliable_count(&addr_b), 1);
    assert!(node_a.peers[&addr_b].unacked_reliable.contains_key(&1));

    // Blind spoofed ACKs (from a random IP or with wrong `connection_id`) CANNOT wipe #1:
    let spoof_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut spoof_ack = Vec::new();
    write_quic_header(&mut spoof_ack, FLAG_ACK_ONLY, 0xdead_beef, 1, 1, 0);
    spoof_sock.send_to(&spoof_ack, addr_a).unwrap();
    // Also send wrong `connection_id` from `node_b`'s actual socket:
    node_b.socket.send_to(&spoof_ack, addr_a).unwrap();
    assert!(node_a.recv_packet().is_err()); // both spoofed ACKs silently dropped, times out
    assert_eq!(node_a.pending_reliable_count(&addr_b), 1);

    // Now `retransmit_unacked()` resends ONLY reliable #1 (`resent == 1`):
    let resent = node_a.retransmit_unacked().unwrap();
    assert_eq!(resent, 1);

    // Node B receives retransmitted #1, advances contiguous watermark across 1..=2, and ACKs `ack_largest = 2`:
    let (_, rx_rel1) = node_b.recv_packet().unwrap();
    assert!(rx_rel1.reliable);
    assert_eq!(rx_rel1.packet_number, 1);
    assert_eq!(rx_rel1.frame.unwrap(), rel_1);

    let (_, final_ack) = node_a.recv_packet().unwrap();
    assert!(final_ack.frame.is_none());
    assert_eq!(final_ack.ack_largest, 2);
    assert_eq!(final_ack.sack_bitmask, 0);
    assert_eq!(node_a.pending_reliable_count(&addr_b), 0);
}

#[test]
fn spoofed_xqf1_flood_from_200_random_ips_cannot_evict_established_peer_40kb_packet() {
    let mut peer_a = UdpQuicEndpoint::bind_loopback(0x3001, Duration::from_millis(60)).unwrap();
    let mut peer_b = UdpQuicEndpoint::bind_loopback(0x4002, Duration::from_millis(60)).unwrap();
    let (addr_a, addr_b) = (peer_a.local_addr(), peer_b.local_addr());

    // 1. Establish `peer_a` as an authenticated peer in `peer_b.peers`:
    let hello = WireFrame {
        channel: ChannelTag::P2pHandshake,
        payload: b"established-session".to_vec(),
    };
    peer_a.send_1rtt_datagram(addr_b, &hello).unwrap();
    let (from, rx_hello) = peer_b.recv_packet().unwrap();
    assert_eq!(from, addr_a);
    assert_eq!(rx_hello.frame.unwrap(), hello);
    assert!(!peer_b.is_known_peer(&addr_a));
    peer_b.mark_peer_authenticated(addr_a);
    assert!(peer_b.is_known_peer(&addr_a));

    // 2. Build a 40 KB reliable packet from `peer_a`, split into `XQF1` fragments (~34 chunks),
    // and deliver the first half so it sits in-flight inside `peer_b.reassembler.known_pending`:
    let big_frame = WireFrame {
        channel: ChannelTag::FinalityCertificate,
        payload: (0..40_000usize).map(|i| ((i * 13) % 251) as u8).collect(),
    };
    let raw_quic = QuicPacket {
        connection_id: 0x3001,
        packet_number: 1,
        ack_largest: 0,
        sack_bitmask: 0,
        reliable: true,
        frame: Some(big_frame.clone()),
    }
    .encode(FLAG_RELIABLE);
    let frags = fragment_packet(0x7788_99aa, &raw_quic).unwrap();
    assert!(frags.len() > 30);
    let mid = frags.len() / 2;

    for f in &frags[..mid] {
        peer_a.socket.send_to(f, addr_b).unwrap();
    }
    // Drain first-half fragments into `peer_b`'s reassembler (times out once all `mid` chunks are absorbed):
    assert!(peer_b.recv_packet().is_err());
    assert_eq!(peer_b.reassembler.known_pending.len(), 1);

    // 3. Flood 200 spoofed `XQF1` fragments from 200 distinct random IPs while `peer_a`'s
    // 40 KB packet is still half-assembled in flight:
    let now = Instant::now();
    let spoof_frags = fragment_packet(0xdead_0001, &[0xaa; 8_000]).unwrap();
    for i in 0..200u16 {
        let spoof_ip = SocketAddr::from(([198, 51, 100, (i % 250) as u8], 20_000 + i));
        assert!(!peer_b.is_known_peer(&spoof_ip));
        assert!(
            peer_b
                .reassembler
                .absorb(spoof_ip, false, &spoof_frags[0], now)
                .is_none()
        );
    }
    assert_eq!(
        peer_b.reassembler.unknown_pending.len(),
        MAX_UNKNOWN_PEER_REASSEMBLIES
    );
    // `peer_a`'s half-assembled 40 KB packet in `known_pending` was NEVER evicted!
    assert_eq!(peer_b.reassembler.known_pending.len(), 1);

    // 4. Deliver the remaining fragments of `peer_a`'s 40 KB packet and verify full reassembly:
    for f in &frags[mid..] {
        peer_a.socket.send_to(f, addr_b).unwrap();
    }
    let (rx_src, rx_big) = peer_b.recv_packet().unwrap();
    assert_eq!(rx_src, addr_a);
    assert!(rx_big.reliable);
    assert_eq!(rx_big.frame.unwrap(), big_frame);
    assert_eq!(peer_b.reassembler.known_pending.len(), 0);
}

#[test]
fn stateless_cookie_guard_rotates_and_peer_table_is_capped() {
    let guard = StatelessCookieGuard::with_rotation_window(Duration::from_secs(60));
    let client_a: SocketAddr = "203.0.113.42:51000".parse().unwrap();
    let client_b: SocketAddr = "203.0.113.42:51001".parse().unwrap();
    let t0 = Instant::now();

    let c0 = guard.cookie_for_at(client_a, t0);
    assert!(guard.verify_cookie_at(client_a, &c0, t0));
    assert!(!guard.verify_cookie_at(client_b, &c0, t0));

    // Still valid in the next 60s window (via `previous_secret`):
    let t1 = t0 + Duration::from_secs(61);
    let c1 = guard.cookie_for_at(client_a, t1);
    assert_ne!(c0, c1);
    assert!(guard.verify_cookie_at(client_a, &c0, t1));
    assert!(guard.verify_cookie_at(client_a, &c1, t1));

    // Expired after 2 full windows (`122s`):
    let t2 = t0 + Duration::from_secs(122);
    assert!(!guard.verify_cookie_at(client_a, &c0, t2));
    assert!(guard.verify_cookie_at(client_a, &c1, t2));

    // Verify `MAX_TRACKED_PEERS` cap evicts idle entries while keeping peers with `unacked_reliable`:
    let mut ep = UdpQuicEndpoint::bind_loopback(0x9999, Duration::from_millis(50)).unwrap();
    let pinned_peer = SocketAddr::from(([198, 51, 100, 1], 9000));
    let mut pinned_session = PeerSession::new(t0);
    pinned_session.established = true;
    pinned_session.unacked_reliable.insert(
        1,
        UnackedReliableFrame {
            encoded_frame: vec![1, 2, 3],
            retries: 0,
        },
    );
    ep.peers.insert(pinned_peer, pinned_session);

    for i in 1..(MAX_TRACKED_PEERS + 32) {
        let ip_c = ((i >> 8) & 0xff) as u8;
        let ip_d = (i & 0xff) as u8;
        let p = SocketAddr::from(([203, 0, ip_c, ip_d], 10_000 + (i as u16 % 5000)));
        assert!(ep.ensure_peer_capacity(p));
        ep.peers
            .insert(p, PeerSession::new(t0 + Duration::from_micros(i as u64)));
    }
    assert_eq!(ep.peers.len(), MAX_TRACKED_PEERS);
    assert!(ep.peers.contains_key(&pinned_peer));
}

#[test]
fn unauthenticated_peers_evict_first_and_dead_reliable_flows_cap_and_expire() {
    let timeout = Duration::from_millis(50);
    let mut ep = UdpQuicEndpoint::bind_loopback(0x5001, timeout).unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_peer = sink.local_addr().unwrap();

    let frame = WireFrame {
        channel: ChannelTag::ShareDagGossip,
        payload: b"bounded-reliable-flow".to_vec(),
    };

    // 1. Outbound traffic alone never marks a peer authenticated (`established == false`).
    for seq in 1..=(MAX_UNACKED_RELIABLE_PER_PEER as u64) {
        assert_eq!(ep.send_reliable(dead_peer, &frame).unwrap(), seq);
    }
    assert!(!ep.is_known_peer(&dead_peer));
    assert_eq!(
        ep.pending_reliable_count(&dead_peer),
        MAX_UNACKED_RELIABLE_PER_PEER
    );

    // 2. The 129th unacked reliable packet to the same peer is refused cleanly.
    assert_eq!(
        ep.send_reliable(dead_peer, &frame).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        ep.pending_reliable_count(&dead_peer),
        MAX_UNACKED_RELIABLE_PER_PEER
    );

    // 3. After `MAX_RELIABLE_RETRIES` retransmissions, dead peer frames are dropped so
    // they stop retransmitting forever and unlock peer-table eviction.
    for _ in 0..MAX_RELIABLE_RETRIES {
        assert_eq!(
            ep.retransmit_unacked().unwrap(),
            MAX_UNACKED_RELIABLE_PER_PEER
        );
    }
    assert_eq!(ep.pending_reliable_count(&dead_peer), 0);
    assert_eq!(ep.retransmit_unacked().unwrap(), 0);

    // 4. Authenticated peers survive spoofed-IP table pressure while unauthenticated entries evict.
    let auth_peer = SocketAddr::from(([8, 8, 8, 8], 9501));
    ep.mark_peer_authenticated(auth_peer);
    assert!(ep.is_known_peer(&auth_peer));
    for i in 0..(MAX_TRACKED_PEERS + 64) {
        let spoof = SocketAddr::from(([1, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 1], 9999));
        assert!(ep.ensure_peer_capacity(spoof));
        ep.peers.insert(spoof, PeerSession::new(Instant::now()));
    }
    assert!(ep.is_known_peer(&auth_peer));
    assert!(!ep.peers.contains_key(&dead_peer));
}

/// Every datagram parser on the UDP socket, fed hostile bytes: random datagrams, cut short,
/// changed, with huge lengths. Each returns `None` or a value and never panics, and the
/// reassembler keeps its bounds while it is fed them.
#[test]
fn hostile_datagrams_never_panic() {
    use crate::wire_test_kit::{XorShift, assert_never_panics, hostile_variants, length_bombs};
    use std::cell::RefCell;

    let mut rng = XorShift::new(0x5551_0000_0005);
    let mut tried = 0;
    let frame = WireFrame {
        channel: ChannelTag::P2pEncryptedMesh,
        payload: rng.bytes(700),
    };
    let mut packets = Vec::new();
    for (flags, ack_only, sack) in [
        (0x01, false, 0),
        (0x02, false, 0),
        (0x04, true, 0),
        (0x02, false, 0xf0f0),
    ] {
        packets.push(
            QuicPacket {
                connection_id: 0x1122_3344_5566_7788,
                packet_number: 9,
                ack_largest: 8,
                sack_bitmask: sack,
                reliable: flags == 0x02,
                frame: (!ack_only).then(|| frame.clone()),
            }
            .encode(flags),
        );
    }
    for valid in packets.iter().chain([&frame.encode()]) {
        let inputs: Vec<_> = hostile_variants(&mut rng, valid, 3_000)
            .chain(length_bombs(valid))
            .collect();
        tried += assert_never_panics("QUIC packet", inputs.clone(), QuicPacket::decode);
        tried += assert_never_panics("wire frame", inputs, WireFrame::decode);
    }
    let random: Vec<_> = (0..30_000usize)
        .map(|i| {
            let mut m = rng.bytes_between(0, 1_300);
            if i.is_multiple_of(2) && m.len() >= 4 {
                m[..4].copy_from_slice(&QUIC_UDP_MAGIC);
            }
            m
        })
        .collect();
    tried += assert_never_panics("random datagram", random.clone(), QuicPacket::decode);
    tried += assert_never_panics("random frame", random, WireFrame::decode);

    // Fragments: real ones, changed ones and forged ones from a handful of senders, all fed
    // to one reassembler, which must neither panic nor grow past its limits.
    let reassembler = RefCell::new(Reassembler::default());
    let now = Instant::now();
    let mut fragments = Vec::new();
    for id in 0..6u64 {
        let packet = rng.bytes_between(1_500, 20_000);
        fragments.extend(fragment_packet(id, &packet).unwrap());
    }
    let mut inputs = Vec::new();
    for f in &fragments {
        inputs.push(f.clone());
        inputs.extend(hostile_variants(&mut rng, f, 200));
        inputs.extend(length_bombs(&f[..FRAG_HEADER_LEN + 8]));
    }
    for _ in 0..20_000 {
        let mut forged = FRAG_MAGIC.to_vec();
        forged.extend_from_slice(&rng.bytes_between(12, 1_300));
        inputs.push(forged);
    }
    let senders = [addr(1), addr(2), addr(3)];
    let next = RefCell::new(0usize);
    tried += assert_never_panics("fragment", inputs, |d| {
        let mut i = next.borrow_mut();
        *i += 1;
        let src = senders[*i % senders.len()];
        let mut r = reassembler.borrow_mut();
        let out = r.absorb(src, i.is_multiple_of(2), d, now);
        assert!(r.pending_count() <= MAX_KNOWN_PEER_REASSEMBLIES + MAX_UNKNOWN_PEER_REASSEMBLIES);
        assert!(
            out.as_ref()
                .is_none_or(|p| p.len() <= MAX_FRAGMENTED_PACKET_BYTES)
        );
        out
    });
    println!("{tried} hostile datagrams handled without a panic");
}

/// An anchor peer the node protects stays in the full peer table however many authenticated
/// newcomers arrive, though it is the oldest and idle; once unprotected it is evicted like
/// any other.
#[test]
fn protected_peers_are_never_evicted_for_newcomers() {
    let t0 = Instant::now();
    let mut ep = UdpQuicEndpoint::bind_loopback(0x4a4c, Duration::from_millis(50)).unwrap();
    let anchor = SocketAddr::from(([198, 51, 100, 7], 9000));
    let mut session = PeerSession::new(t0);
    session.established = true;
    ep.peers.insert(anchor, session);
    assert!(ep.set_peer_protected(anchor, true));
    // Broadcast and unspecified addresses are never tracked, so never protected.
    assert!(!ep.set_peer_protected(SocketAddr::from(([255, 255, 255, 255], 1)), true));

    let newcomer =
        |i: usize| SocketAddr::from(([203, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 9], 10_000));
    for i in 1..(MAX_TRACKED_PEERS + 64) {
        let p = newcomer(i);
        assert!(ep.ensure_peer_capacity(p));
        let mut s = PeerSession::new(t0 + Duration::from_secs(1) + Duration::from_micros(i as u64));
        s.established = true;
        ep.peers.insert(p, s);
    }
    assert_eq!(ep.peers.len(), MAX_TRACKED_PEERS);
    assert!(ep.peers.contains_key(&anchor), "the anchor was evicted");

    // A protected peer not tracked yet is added, evicting an unprotected one.
    let second = SocketAddr::from(([198, 51, 100, 8], 9000));
    assert!(ep.set_peer_protected(second, true));
    assert!(ep.peers.get(&second).is_some_and(|s| s.protected));
    assert_eq!(ep.peers.len(), MAX_TRACKED_PEERS);

    // Lifting the protection makes the oldest idle peer evictable again.
    assert!(!ep.set_peer_protected(anchor, false));
    assert!(ep.ensure_peer_capacity(newcomer(MAX_TRACKED_PEERS + 100)));
    assert!(!ep.peers.contains_key(&anchor));
}
