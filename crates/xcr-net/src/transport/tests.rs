// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Transport tests over real loopback UDP sockets.

use super::session::PeerSession;
use super::*;
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use crate::{ChannelTag, WireFrame};

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

#[test]
fn hybrid_sized_frames_cross_real_udp_as_fragments() {
    let timeout = Duration::from_millis(500);
    let mut a = UdpQuicEndpoint::bind_loopback(0x1001, timeout).unwrap();
    let mut b = UdpQuicEndpoint::bind_loopback(0x2002, timeout).unwrap();
    let (addr_a, addr_b) = (a.local_addr(), b.local_addr());
    b.mark_peer_authenticated(addr_a);

    // A first hybrid spend (~5.4 KB signature) and a 40 KB frame.
    for size in [5_600usize, 40_000] {
        let frame = WireFrame {
            channel: ChannelTag::ShareDagGossip,
            payload: (0..size).map(|i| (i % 251) as u8).collect(),
        };
        a.send_1rtt_datagram(addr_b, &frame).unwrap();
        let (from, pkt) = b.recv_packet().unwrap();
        assert_eq!(from, addr_a);
        assert_eq!(pkt.frame, frame);
    }
    assert_eq!(b.reassembler.pending_count(), 0);
}

#[test]
fn fragments_reassemble_out_of_order_with_duplicates() {
    let packet: Vec<u8> = (0..9_000u32).map(|i| (i * 7) as u8).collect();
    let frags = fragment_packet(42, FragmentCookies::default(), &packet).unwrap();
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
    let other = fragment_packet(42, FragmentCookies::default(), &[9u8; 3_000]).unwrap();
    assert!(r.absorb(addr(2), false, &other[0], now).is_none());
    assert!(r.absorb(addr(1), false, &frags[0], now).is_none());
    assert_eq!(r.pending_count(), 2);
}

#[test]
fn small_packets_are_not_fragmented_and_oversized_ones_are_refused() {
    let small = vec![1u8; MAX_DATAGRAM_BYTES];
    assert_eq!(
        fragment_packet(1, FragmentCookies::default(), &small).unwrap(),
        vec![small]
    );
    assert!(
        fragment_packet(
            1,
            FragmentCookies::default(),
            &vec![0u8; MAX_FRAGMENTED_PACKET_BYTES + 1]
        )
        .is_err()
    );
    assert!(
        fragment_packet(
            1,
            FragmentCookies::default(),
            &vec![0u8; MAX_FRAGMENTED_PACKET_BYTES]
        )
        .is_ok()
    );
}

#[test]
fn malformed_fragments_are_ignored() {
    let frags = fragment_packet(7, FragmentCookies::default(), &[5u8; 4_000]).unwrap();
    let now = Instant::now();
    let mut r = Reassembler::default();
    let mut bad_count = frags[0].clone();
    bad_count[30..32].copy_from_slice(&(MAX_FRAGMENTS as u16 + 1).to_le_bytes());
    let mut bad_index = frags[0].clone();
    bad_index[28..30].copy_from_slice(&9u16.to_le_bytes());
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
    wrong_count[30..32].copy_from_slice(&9u16.to_le_bytes());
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
        let f = fragment_packet(id, FragmentCookies::default(), &[0u8; 3_000]).unwrap();
        r.absorb(addr(1), false, &f[0], now);
    }
    assert_eq!(r.pending_count(), MAX_PENDING_PER_PEER);
    // Many senders together are capped at MAX_PENDING_REASSEMBLIES.
    for port in 2..200u16 {
        let f = fragment_packet(1, FragmentCookies::default(), &[0u8; 3_000]).unwrap();
        r.absorb(addr(port), false, &f[0], now);
    }
    assert_eq!(r.pending_count(), MAX_PENDING_REASSEMBLIES);
    // Stale entries are dropped once the timeout passes.
    let later = now + REASSEMBLY_TIMEOUT + Duration::from_millis(1);
    let f = fragment_packet(999, FragmentCookies::default(), &[0u8; 3_000]).unwrap();
    r.absorb(addr(500), false, &f[0], later);
    assert_eq!(r.pending_count(), 1);
}

#[test]
fn real_udp_1rtt_datagrams_number_their_packets() {
    let timeout = Duration::from_millis(500);
    let mut node_a = UdpQuicEndpoint::bind_loopback(0x1001, timeout).unwrap();
    let mut node_b = UdpQuicEndpoint::bind_loopback(0x2002, timeout).unwrap();
    let (addr_a, addr_b) = (node_a.local_addr(), node_b.local_addr());
    let vote = WireFrame {
        channel: ChannelTag::FastPathVote,
        payload: b"epoch-0-vote".to_vec(),
    };
    for n in 1..=3u64 {
        assert_eq!(node_a.send_1rtt_datagram(addr_b, &vote).unwrap(), n);
        let (from, pkt) = node_b.recv_packet().unwrap();
        assert_eq!(from, addr_a);
        assert_eq!(pkt.connection_id, 0x1001);
        assert_eq!(pkt.packet_number, n);
        assert_eq!(pkt.frame, vote);
    }
    // Nothing is acknowledged: B sends nothing back.
    assert!(node_a.recv_packet().is_err());
}

/// The reliable, acknowledgement-only and selective-ACK packet types are gone: nothing sent
/// them, and a node that still answered them reflected an ACK for every forged one. Packets of
/// those types, and every packet under the retired `XQ01` header, no longer parse.
#[test]
fn retired_reliable_and_ack_packets_do_not_parse() {
    let frame = WireFrame {
        channel: ChannelTag::BftDagVertex,
        payload: b"vertex".to_vec(),
    };
    let good = QuicPacket {
        connection_id: 7,
        packet_number: 1,
        frame: frame.clone(),
    }
    .encode();
    assert_eq!(&good[..4], b"XQ02");
    assert_eq!(QuicPacket::decode(&good).unwrap().frame, frame);
    // Old packet types: reliable (0x02), ACK-only (0x04), SACK (0x08) and their mixes.
    for flags in [0x00u8, 0x02, 0x03, 0x04, 0x08, 0x09, 0x0a, 0xff] {
        let mut p = good.clone();
        p[4] = flags;
        assert!(QuicPacket::decode(&p).is_none(), "type {flags:#x} parsed");
    }
    // The old header, with acknowledgement fields: `XQ01`, type, cid, number, ack, frame.
    let mut old = b"XQ01".to_vec();
    old.push(0x01);
    old.extend_from_slice(&[0u8; 24]);
    old.extend_from_slice(&frame.encode());
    assert!(QuicPacket::decode(&old).is_none());
    let mut renamed = old.clone();
    renamed[..4].copy_from_slice(b"XQ02");
    assert!(QuicPacket::decode(&renamed).is_none_or(|p| p.frame != frame));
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
    assert_eq!(rx_hello.frame, hello);
    assert!(!peer_b.is_known_peer(&addr_a));
    peer_b.mark_peer_authenticated(addr_a);
    assert!(peer_b.is_known_peer(&addr_a));

    // 2. Build a 40 KB packet from `peer_a`, split into `XQF2` fragments (~34 chunks),
    // and deliver the first half so it sits in-flight inside `peer_b.reassembler.known_pending`:
    let big_frame = WireFrame {
        channel: ChannelTag::FinalityCertificate,
        payload: (0..40_000usize).map(|i| ((i * 13) % 251) as u8).collect(),
    };
    let raw_quic = QuicPacket {
        connection_id: 0x3001,
        packet_number: 1,
        frame: big_frame.clone(),
    }
    .encode();
    let frags = fragment_packet(0x7788_99aa, FragmentCookies::default(), &raw_quic).unwrap();
    assert!(frags.len() > 30);
    let mid = frags.len() / 2;

    for f in &frags[..mid] {
        peer_a.socket.send_to(f, addr_b).unwrap();
    }
    // Drain first-half fragments into `peer_b`'s reassembler (times out once all `mid` chunks are absorbed):
    assert!(peer_b.recv_packet().is_err());
    assert_eq!(peer_b.reassembler.known_pending.len(), 1);

    // 3. Flood 200 spoofed `XQF2` fragments from 200 distinct random IPs while `peer_a`'s
    // 40 KB packet is still half-assembled in flight:
    let now = Instant::now();
    let spoof_frags =
        fragment_packet(0xdead_0001, FragmentCookies::default(), &[0xaa; 8_000]).unwrap();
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
    assert_eq!(rx_big.frame, big_frame);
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

    // The peer table is capped at `MAX_TRACKED_PEERS`, evicting the oldest idle entry.
    let mut ep = UdpQuicEndpoint::bind_loopback(0x9999, Duration::from_millis(50)).unwrap();
    for i in 0..(MAX_TRACKED_PEERS + 32) {
        let ip_c = ((i >> 8) & 0xff) as u8;
        let ip_d = (i & 0xff) as u8;
        let p = SocketAddr::from(([203, 0, ip_c, ip_d], 10_000 + (i as u16 % 5000)));
        assert!(ep.ensure_peer_capacity(p));
        ep.peers
            .insert(p, PeerSession::new(t0 + Duration::from_micros(i as u64)));
    }
    assert_eq!(ep.peers.len(), MAX_TRACKED_PEERS);
    assert!(
        !ep.peers
            .contains_key(&SocketAddr::from(([203, 0, 0, 0], 10_000)))
    );
}

#[test]
fn unauthenticated_peers_evict_first() {
    let timeout = Duration::from_millis(50);
    let mut ep = UdpQuicEndpoint::bind_loopback(0x5001, timeout).unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_peer = sink.local_addr().unwrap();

    let frame = WireFrame {
        channel: ChannelTag::ShareDagGossip,
        payload: b"one-way".to_vec(),
    };

    // 1. Outbound traffic alone never marks a peer authenticated (`established == false`).
    for _ in 0..4 {
        ep.send_1rtt_datagram(dead_peer, &frame).unwrap();
    }
    assert!(!ep.is_known_peer(&dead_peer));

    // 2. Authenticated peers survive spoofed-IP table pressure while unauthenticated entries evict.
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
    let packets = [QuicPacket {
        connection_id: 0x1122_3344_5566_7788,
        packet_number: 9,
        frame: frame.clone(),
    }
    .encode()];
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
        fragments.extend(fragment_packet(id, FragmentCookies::default(), &packet).unwrap());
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

fn fragments_from(ep: &UdpQuicEndpoint, src: SocketAddr, id: u64, now: Instant) -> Vec<Vec<u8>> {
    let packet = QuicPacket {
        connection_id: 0x77,
        packet_number: 1,
        frame: WireFrame {
            channel: ChannelTag::P2pHandshake,
            payload: vec![0x42; 3_000],
        },
    }
    .encode();
    let cookies = FragmentCookies {
        echo: ep.cookie_guard.cookie_for_at(src, now),
        ret: [9; 8],
    };
    fragment_packet(id, cookies, &packet).unwrap()
}

/// Fragments from senders that are not authenticated peers and don't echo their address's
/// cookie, whatever else they carry, leave no reassembly state and no peer entry behind.
#[test]
fn spoofed_fragments_without_a_cookie_leave_the_reassembly_pool_empty() {
    let mut ep = UdpQuicEndpoint::bind_loopback(0x6001, Duration::from_millis(50)).unwrap();
    let now = Instant::now();
    let packet = vec![0x5au8; 8_000];
    for i in 0..3_000u32 {
        let src = SocketAddr::from(([198, 18, (i >> 8) as u8, i as u8], 30_000 + (i % 7) as u16));
        let cookies = FragmentCookies {
            echo: (i as u64).to_le_bytes(),
            ret: [1; 8],
        };
        for f in fragment_packet(u64::from(i), cookies, &packet).unwrap() {
            assert!(ep.on_datagram(src, &f, now).is_none());
        }
    }
    assert_eq!(ep.reassembler.pending_count(), 0);
    assert!(ep.peers.is_empty());
    // A whole packet over one datagram that isn't fragmented is dropped too.
    let oversized = QuicPacket {
        connection_id: 1,
        packet_number: 1,
        frame: WireFrame {
            channel: ChannelTag::P2pHandshake,
            payload: vec![1; 1_300],
        },
    }
    .encode();
    assert!(ep.on_datagram(addr(9), &oversized, now).is_none());
}

/// A cookie is bound to the address it was handed to: echoed from another address, even one
/// differing only in its port, it opens nothing.
#[test]
fn a_cookie_from_another_address_is_refused() {
    let mut ep = UdpQuicEndpoint::bind_loopback(0x6002, Duration::from_millis(50)).unwrap();
    let now = Instant::now();
    let owner = SocketAddr::from(([203, 0, 113, 5], 40_000));
    let frags = fragments_from(&ep, owner, 1, now);
    for thief in [
        SocketAddr::from(([203, 0, 113, 5], 40_001)),
        SocketAddr::from(([203, 0, 113, 6], 40_000)),
    ] {
        for f in &frags {
            assert!(ep.on_datagram(thief, f, now).is_none());
        }
        assert_eq!(ep.reassembler.pending_count(), 0);
    }
    // From its own address the same fragments reassemble, and the sender's return cookie is
    // kept for answering it.
    let (last, rest) = frags.split_last().unwrap();
    for f in rest {
        assert!(ep.on_datagram(owner, f, now).is_none());
    }
    assert_eq!(ep.reassembler.pending_count(), 1);
    let pkt = ep.on_datagram(owner, last, now).unwrap();
    assert_eq!(pkt.frame.payload, vec![0x42; 3_000]);
    assert_eq!(ep.peer_cookie(&owner), Some([9; 8]));
}

/// The cookie secret rotates every 60 seconds and the previous secret stays valid, so a cookie
/// opens reassembly for between 60 and 120 seconds, never longer.
#[test]
fn a_cookie_survives_secret_rotation_within_its_window() {
    let mut ep = UdpQuicEndpoint::bind_loopback(0x6003, Duration::from_millis(50)).unwrap();
    let src = SocketAddr::from(([203, 0, 113, 9], 41_000));
    let t0 = Instant::now();
    let frags = fragments_from(&ep, src, 1, t0);
    let later_frags = fragments_from(&ep, src, 2, t0);
    let t1 = t0 + COOKIE_ROTATION_WINDOW + Duration::from_secs(30);
    assert!(ep.on_datagram(src, &frags[0], t1).is_none());
    assert_eq!(
        ep.reassembler.pending_count(),
        1,
        "refused after one rotation"
    );
    ep.reassembler.clear();
    ep.peers.clear();

    let late = t0 + COOKIE_ROTATION_WINDOW * 2 + Duration::from_secs(5);
    assert!(ep.on_datagram(src, &later_frags[0], late).is_none());
    assert_eq!(
        ep.reassembler.pending_count(),
        0,
        "accepted after two rotations"
    );
}

/// A cookie request must be one full datagram of zeros after its cookie, and the answer is 20
/// bytes: a sender with a forged address gets back a sixtieth of what it sent.
#[test]
fn cookie_requests_are_padded_and_answered_small() {
    let mut ep = UdpQuicEndpoint::bind_loopback(0x6004, Duration::from_millis(100)).unwrap();
    let asker = UdpSocket::bind("127.0.0.1:0").unwrap();
    asker
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let full = super::retry_cookie::encode_cookie_request([7; 8]);
    assert_eq!(full.len(), MAX_DATAGRAM_BYTES);
    let mut short = full.clone();
    short.truncate(600);
    let mut not_zero = full.clone();
    not_zero[700] = 1;
    let mut reply = [0u8; 64];
    for bad in [&short, &not_zero] {
        asker.send_to(bad, ep.local_addr()).unwrap();
        assert!(ep.recv_packet().is_err());
        assert!(
            asker.recv_from(&mut reply).is_err(),
            "answered a bad request"
        );
    }
    asker.send_to(&full, ep.local_addr()).unwrap();
    assert!(ep.recv_packet().is_err());
    let (len, _) = asker.recv_from(&mut reply).unwrap();
    assert_eq!(len, 20);
    assert!(len * 60 <= MAX_DATAGRAM_BYTES);
    let (echo, cookie) = super::retry_cookie::decode_cookie_reply(&reply[..len]).unwrap();
    assert_eq!(echo, [7; 8]);
    assert!(ep.verify_cookie(asker.local_addr().unwrap(), &cookie));
    // Answering keeps no state.
    assert!(ep.peers.is_empty());
}

/// Two endpoints that are not each other's authenticated peers and have never exchanged a
/// cookie: the first fragmented packet is answered with a cookie and goes out again at once
/// with it, and the receiver can answer with fragments straight away, on the cookie the
/// sender's fragments carried.
#[test]
fn a_fragmented_packet_without_a_cookie_is_sent_again_with_one() {
    let timeout = Duration::from_millis(200);
    let mut a = UdpQuicEndpoint::bind_loopback(0x7001, timeout).unwrap();
    let mut b = UdpQuicEndpoint::bind_loopback(0x7002, timeout).unwrap();
    let (addr_a, addr_b) = (a.local_addr(), b.local_addr());
    let request = WireFrame {
        channel: ChannelTag::ClientRpcRequest,
        payload: (0..5_600usize).map(|i| (i % 253) as u8).collect(),
    };
    a.send_1rtt_datagram(addr_b, &request).unwrap();
    assert!(b.recv_packet().is_err(), "kept without a cookie");
    assert_eq!(b.reassembler.pending_count(), 0);
    assert!(a.recv_packet().is_err()); // takes in b's cookie and sends the packet again
    assert!(a.peer_cookie(&addr_b).is_some());
    let (from, pkt) = b.recv_packet().unwrap();
    assert_eq!(from, addr_a);
    assert_eq!(pkt.frame, request);

    let reply = WireFrame {
        channel: ChannelTag::ClientRpcResponse,
        payload: vec![0x33; 20_000],
    };
    b.send_1rtt_datagram(addr_a, &reply).unwrap();
    let (from, pkt) = a.recv_packet().unwrap();
    assert_eq!(from, addr_b);
    assert_eq!(pkt.frame, reply);
    // A forged cookie reply, one that doesn't echo a's cookie for b, changes nothing.
    let cookie = a.peer_cookie(&addr_b).unwrap();
    let forged = super::retry_cookie::encode_cookie_reply([0; 8], [0xee; 8]);
    assert!(a.on_datagram(addr_b, &forged, Instant::now()).is_none());
    assert_eq!(a.peer_cookie(&addr_b), Some(cookie));
}

/// A dual-stack socket hears IPv4 peers at IPv4-mapped addresses; the transport keys them by
/// their IPv4 form and writes them back mapped, so a peer has one address however it is heard.
#[test]
fn ipv4_mapped_peers_have_one_address() {
    let v4: SocketAddr = "203.0.113.7:9400".parse().unwrap();
    let mapped: SocketAddr = "[::ffff:203.0.113.7]:9400".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::7]:9400".parse().unwrap();
    assert_eq!(canonical_peer_addr(mapped), v4);
    assert_eq!(canonical_peer_addr(v4), v4);
    assert_eq!(canonical_peer_addr(v6), v6);
    assert_eq!(wire_peer_addr(true, v4), mapped);
    assert_eq!(wire_peer_addr(false, v4), v4);
    assert_eq!(wire_peer_addr(true, v6), v6);
    assert_eq!(canonical_peer_addr(wire_peer_addr(true, v4)), v4);
}

/// The receive thread copies a datagram onto its queue only after the size cap. A longer
/// one is dropped first, so a sender with no cookie cannot fill the queue with 64 KB copies.
#[test]
fn the_receive_thread_drops_an_oversized_datagram_before_queueing_it() {
    let mut ep = UdpQuicEndpoint::bind_loopback(0x6101, Duration::from_millis(50)).unwrap();
    ep.spawn_receive_thread().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender
        .send_to(&vec![0u8; MAX_DATAGRAM_BYTES + 1], ep.local_addr())
        .unwrap();
    sender.send_to(&[0u8; 32], ep.local_addr()).unwrap();
    let started = Instant::now();
    let queued = loop {
        let n = ep.receive_queue_len();
        if n > 1 {
            break n;
        }
        if n == 1 {
            break n;
        }
        if started.elapsed() > Duration::from_secs(2) {
            break n;
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(queued, 1, "an oversized datagram was queued");
}

/// A node bound to `[::]` reaches an IPv4 peer. Windows leaves `IPV6_V6ONLY` on, which
/// refuses the IPv4-mapped address the transport writes, and the node then dies on its
/// first such dial.
#[test]
fn an_ipv6_endpoint_reaches_an_ipv4_peer() {
    let ep =
        UdpQuicEndpoint::bind("[::]:0".parse().unwrap(), 1, Duration::from_millis(20)).unwrap();
    let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    send_to_peer(&ep.socket, true, &[1u8], v4.local_addr().unwrap()).unwrap();
}

/// An IPv4 endpoint dials only unicast IPv4 addresses (IPv4-mapped ones included); never an IPv6
/// address it has no route to, nor a multicast, broadcast or unspecified one, nor port 0.
#[test]
fn an_endpoint_dials_only_unicast_addresses_of_its_family() {
    let ep = UdpQuicEndpoint::bind_loopback(1, Duration::from_millis(5)).unwrap();
    for ok in [
        "127.0.0.1:9400",
        "203.0.113.7:9400",
        "[::ffff:203.0.113.7]:9400",
    ] {
        assert!(ep.can_dial(&ok.parse().unwrap()), "{ok}");
    }
    for no in [
        "[2001:db8::7]:9400",
        "[::1]:9400",
        "0.0.0.0:9400",
        "255.255.255.255:9400",
        "239.255.88.67:9400",
        "127.0.0.1:0",
    ] {
        assert!(!ep.can_dial(&no.parse().unwrap()), "{no}");
    }
}
