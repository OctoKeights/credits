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

//! Inbound transport handshakes that have not proven an identity yet.
//!
//! The handshake (`xcr_crypto::aead`, version 2) has four flights. Between answering a
//! stranger's flight 1 and receiving its flight 3 a responder has to remember a little: its own
//! fresh keys and the secret both sides now share. [`InboundHandshakes`] is where that lives,
//! and it is kept small on purpose, because anyone can send a flight 1, from any source
//! address, without proving anything:
//!
//! - one entry per source address, [`MAX_INBOUND_HANDSHAKES_PER_IP`] per IP address and
//!   [`MAX_INBOUND_HANDSHAKES`] in all, the oldest making room for the newest;
//! - an entry lives for [`INBOUND_HANDSHAKE_TTL`] at most;
//! - an entry holds no identity and no session. A peer gets a session, and a place among the
//!   authenticated peers, only when its flight 3 carries this handshake's key confirmation and
//!   a valid hybrid signature over the whole transcript.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_crypto::{
    AuthenticatedPeer, HandshakeAuth, HandshakeAuthError, HandshakeInit, HandshakeResp,
    PeerIdentity, ResponderHandshake, SessionCipher, domain_hash,
};
use xcr_types::Hash32;

/// Most inbound handshakes waiting for their flight 3 at once (about 1.3 KB each).
pub const MAX_INBOUND_HANDSHAKES: usize = 1_024;
/// Most of them from one IP address, whatever its ports.
pub const MAX_INBOUND_HANDSHAKES_PER_IP: usize = 8;
/// How long an inbound handshake waits for its flight 3. An initiator gives up and starts
/// again well before this.
pub const INBOUND_HANDSHAKE_TTL: Duration = Duration::from_secs(3);

struct Pending {
    state: ResponderHandshake,
    /// Which flight 1 this answers, so the same one sent again gets the same answer.
    init_id: Hash32,
    resp: HandshakeResp,
    started: Instant,
}

/// The responder's half-finished handshakes, by the address that started them.
pub struct InboundHandshakes {
    network_id: Hash32,
    pending: HashMap<SocketAddr, Pending>,
}

impl InboundHandshakes {
    /// A table for handshakes on the network `network_id`
    /// (`xcr_crypto::handshake_network_id`). Flights for any other network are not answered.
    pub fn new(network_id: Hash32) -> Self {
        Self {
            network_id,
            pending: HashMap::new(),
        }
    }

    /// The network this node hands out and accepts handshakes for.
    #[inline]
    pub const fn network_id(&self) -> &Hash32 {
        &self.network_id
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// `true` while `src` has a handshake here that is still waiting for its flight 3.
    pub fn contains(&self, src: &SocketAddr, now: Instant) -> bool {
        self.pending
            .get(src)
            .is_some_and(|p| now.saturating_duration_since(p.started) < INBOUND_HANDSHAKE_TTL)
    }

    /// Drops the handshake `src` started, if any.
    pub fn forget(&mut self, src: &SocketAddr) {
        self.pending.remove(src);
    }

    /// Drops every handshake older than [`INBOUND_HANDSHAKE_TTL`].
    pub fn expire(&mut self, now: Instant) {
        self.pending
            .retain(|_, p| now.saturating_duration_since(p.started) < INBOUND_HANDSHAKE_TTL);
    }

    /// Flight 1 from `src`: returns the flight 2 to send back, or `None` to stay silent
    /// (another network, or keys that can't be used).
    ///
    /// The same flight 1 again gets the same answer and costs nothing more. A different one
    /// from the same address replaces what was there: the initiator has started over.
    /// `ephemeral_entropy` must be fresh and unpredictable for every call.
    pub fn on_init(
        &mut self,
        local: &PeerIdentity,
        src: SocketAddr,
        init: &HandshakeInit,
        ephemeral_entropy: &[u8; 32],
        now: Instant,
    ) -> Option<HandshakeResp> {
        if init.network_id != self.network_id {
            return None;
        }
        self.expire(now);
        let init_id = domain_hash(
            "XCR.NET.INBOUND_HANDSHAKE_ID.V1",
            &[
                init.network_id.as_bytes(),
                &init.ephemeral_pub,
                &init.kem_encapsulation_key,
            ],
        );
        if let Some(p) = self.pending.get(&src)
            && p.init_id == init_id
        {
            return Some(p.resp.clone());
        }
        let (state, resp) =
            ResponderHandshake::accept(local, &self.network_id, init, ephemeral_entropy)?;
        self.pending.remove(&src);
        self.make_room(src);
        self.pending.insert(
            src,
            Pending {
                state,
                init_id,
                resp: resp.clone(),
                started: now,
            },
        );
        Some(resp)
    }

    /// Flight 3 from `src`: on success returns the session, the flight 4 to send back and the
    /// peer whose identity is now proven, and forgets the handshake, so the same flight 3 is
    /// never accepted twice.
    ///
    /// A flight without this handshake's key confirmation (forged, stale, or for another
    /// handshake) changes nothing: the real one can still arrive. One with the confirmation
    /// but an invalid identity proof ends the handshake.
    pub fn on_auth(
        &mut self,
        local: &PeerIdentity,
        src: SocketAddr,
        auth: &HandshakeAuth,
        now: Instant,
    ) -> Option<(SessionCipher, HandshakeAuth, AuthenticatedPeer)> {
        if !self.contains(&src, now) {
            self.pending.remove(&src);
            return None;
        }
        match self.pending.get(&src)?.state.finish(local, auth) {
            Ok(done) => {
                self.pending.remove(&src);
                Some(done)
            }
            Err(HandshakeAuthError::BadProof) => {
                self.pending.remove(&src);
                None
            }
            Err(HandshakeAuthError::NotForThisHandshake) => None,
        }
    }

    /// Makes room for one more entry from `src`: the oldest from its IP address if that
    /// address is at its limit, otherwise the oldest of all if the table is full.
    fn make_room(&mut self, src: SocketAddr) {
        let ip = src.ip();
        let from_ip = self.pending.keys().filter(|a| a.ip() == ip).count();
        let oldest = |keep: &dyn Fn(&SocketAddr) -> bool| {
            self.pending
                .iter()
                .filter(|(a, _)| keep(a))
                .min_by_key(|(_, p)| p.started)
                .map(|(a, _)| *a)
        };
        let evict = if from_ip >= MAX_INBOUND_HANDSHAKES_PER_IP {
            oldest(&|a| a.ip() == ip)
        } else if self.pending.len() >= MAX_INBOUND_HANDSHAKES {
            oldest(&|_| true)
        } else {
            None
        };
        if let Some(addr) = evict {
            self.pending.remove(&addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::MAX_DATAGRAM_BYTES;
    use crate::{ChannelTag, P2pHandshakePacket, QuicPacket, UdpQuicEndpoint, WireFrame};
    use std::net::{IpAddr, Ipv4Addr};
    use xcr_crypto::{InitiatorHandshake, handshake_network_id};

    fn net() -> Hash32 {
        handshake_network_id("xcr-inbound-test", 1)
    }

    fn addr(ip_low: u32, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + ip_low)), port)
    }

    /// Bytes on the wire for one handshake packet sent as a 1-RTT datagram.
    fn wire_len(packet: &P2pHandshakePacket) -> usize {
        QuicPacket {
            connection_id: 1,
            packet_number: 1,
            frame: WireFrame {
                channel: ChannelTag::P2pHandshake,
                payload: packet.encode(),
            },
        }
        .encode()
        .len()
    }

    #[test]
    fn a_session_exists_only_after_a_proven_flight_three_and_only_once() {
        let alice = PeerIdentity::from_seed([0xa1; 32]);
        let bob = PeerIdentity::from_seed([0xb0; 32]);
        let mallory = PeerIdentity::from_seed([0x4d; 32]);
        let (alice_addr, mallory_addr) = (addr(1, 9000), addr(2, 9000));
        let t0 = Instant::now();
        let mut inbound = InboundHandshakes::new(net());

        // Another network's flight 1 gets no answer and leaves no state.
        let other_net = handshake_network_id("xcr-inbound-test", 2);
        let (_, foreign) = InitiatorHandshake::start(&alice, &other_net, &[1; 32]);
        assert!(
            inbound
                .on_init(&bob, alice_addr, &foreign, &[2; 32], t0)
                .is_none()
        );
        assert!(inbound.is_empty());

        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[3; 32]);
        let resp = inbound
            .on_init(&bob, alice_addr, &init, &[4; 32], t0)
            .unwrap();
        assert!(inbound.contains(&alice_addr, t0));
        // The same flight 1 again: the same answer, whatever entropy is offered, no new state.
        let again = inbound.on_init(&bob, alice_addr, &init, &[5; 32], t0);
        assert_eq!(again.as_ref(), Some(&resp));
        assert_eq!(inbound.len(), 1);

        let flight3 = state.answer(&alice, &resp).unwrap();

        // Mallory has her own handshake under way. Alice's flight 3, sent from Mallory's
        // address, or a changed copy sent from Alice's, gets nothing and breaks nothing.
        let (mut m_state, m_init) = InitiatorHandshake::start(&mallory, &net(), &[6; 32]);
        let m_resp = inbound
            .on_init(&bob, mallory_addr, &m_init, &[7; 32], t0)
            .unwrap();
        assert!(inbound.on_auth(&bob, mallory_addr, &flight3, t0).is_none());
        let mut changed = flight3.clone();
        changed.static_pub[0] ^= 1;
        assert!(inbound.on_auth(&bob, alice_addr, &changed, t0).is_none());
        assert!(inbound.contains(&alice_addr, t0));
        assert!(inbound.contains(&mallory_addr, t0));

        // The real flight 3 from Alice's address: a session, and Alice as the proven peer.
        let (mut bob_cipher, flight4, peer) =
            inbound.on_auth(&bob, alice_addr, &flight3, t0).unwrap();
        assert_eq!(peer.address(), alice.address());
        assert!(!inbound.contains(&alice_addr, t0));
        let (mut alice_cipher, seen) = state.finish(&alice, &flight4).unwrap();
        assert_eq!(seen.address(), bob.address());
        assert_eq!(
            bob_cipher.open(&alice_cipher.seal(b"proven")).unwrap(),
            b"proven"
        );
        // The same flight 3 again finds nothing to finish.
        assert!(inbound.on_auth(&bob, alice_addr, &flight3, t0).is_none());

        // Mallory finishes too, as Mallory.
        let m_flight3 = m_state.answer(&mallory, &m_resp).unwrap();
        let (_, _, peer) = inbound.on_auth(&bob, mallory_addr, &m_flight3, t0).unwrap();
        assert_eq!(peer.address(), mallory.address());
        assert!(inbound.is_empty());
    }

    #[test]
    fn unauthenticated_handshake_state_is_bounded_and_expires() {
        let alice = PeerIdentity::from_seed([0xa2; 32]);
        let bob = PeerIdentity::from_seed([0xb2; 32]);
        let t0 = Instant::now();
        let mut inbound = InboundHandshakes::new(net());
        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let (_, init2) = InitiatorHandshake::start(&alice, &net(), &[2; 32]);

        // One entry per source address: a new flight 1 replaces the earlier one.
        let first = inbound
            .on_init(&bob, addr(1, 1), &init, &[3; 32], t0)
            .unwrap();
        let second = inbound
            .on_init(&bob, addr(1, 1), &init2, &[4; 32], t0)
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(inbound.len(), 1);
        let stale = state.answer(&alice, &first).unwrap();
        assert!(inbound.on_auth(&bob, addr(1, 1), &stale, t0).is_none());

        // At most `MAX_INBOUND_HANDSHAKES_PER_IP` per IP address: the oldest goes first.
        let mut inbound = InboundHandshakes::new(net());
        for port in 0..20u16 {
            let at = t0 + Duration::from_millis(u64::from(port));
            assert!(
                inbound
                    .on_init(&bob, addr(7, 100 + port), &init, &[port as u8; 32], at)
                    .is_some()
            );
            assert!(inbound.len() <= MAX_INBOUND_HANDSHAKES_PER_IP);
        }
        let now = t0 + Duration::from_millis(20);
        assert_eq!(inbound.len(), MAX_INBOUND_HANDSHAKES_PER_IP);
        assert!(!inbound.contains(&addr(7, 100), now));
        assert!(inbound.contains(&addr(7, 119), now));

        // At most `MAX_INBOUND_HANDSHAKES` in all, however many addresses ask.
        let mut inbound = InboundHandshakes::new(net());
        for i in 0..(MAX_INBOUND_HANDSHAKES as u32 + 200) {
            let at = t0 + Duration::from_micros(u64::from(i));
            inbound.on_init(&bob, addr(1_000 + i, 9), &init, &[i as u8; 32], at);
            assert!(inbound.len() <= MAX_INBOUND_HANDSHAKES);
        }
        assert_eq!(inbound.len(), MAX_INBOUND_HANDSHAKES);
        let now = t0 + Duration::from_millis(2);
        assert!(!inbound.contains(&addr(1_000, 9), now));
        assert!(inbound.contains(&addr(1_000 + MAX_INBOUND_HANDSHAKES as u32 + 199, 9), now));

        // Entries expire: a flight 3 that comes too late finds nothing, and the next flight 1
        // clears out everything that is too old.
        let mut inbound = InboundHandshakes::new(net());
        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[9; 32]);
        let resp = inbound
            .on_init(&bob, addr(1, 1), &init, &[8; 32], t0)
            .unwrap();
        inbound.on_init(&bob, addr(2, 1), &init2, &[7; 32], t0);
        let flight3 = state.answer(&alice, &resp).unwrap();
        let late = t0 + INBOUND_HANDSHAKE_TTL;
        assert!(!inbound.contains(&addr(1, 1), late));
        assert!(inbound.on_auth(&bob, addr(1, 1), &flight3, late).is_none());
        inbound.on_init(&bob, addr(3, 1), &init2, &[6; 32], late);
        assert_eq!(inbound.len(), 1);
        inbound.forget(&addr(3, 1));
        assert!(inbound.is_empty());
    }

    #[test]
    fn version_one_and_unknown_handshake_packets_are_not_parsed() {
        let alice = PeerIdentity::from_seed([0xa3; 32]);
        let bob = PeerIdentity::from_seed([0xb3; 32]);
        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let (pending, resp) = ResponderHandshake::accept(&bob, &net(), &init, &[2; 32]).unwrap();
        let flight3 = state.answer(&alice, &resp).unwrap();
        let (_, flight4, _) = pending.finish(&bob, &flight3).unwrap();

        // The four flights and the hole-punch probe round-trip, each under its own tag.
        let packets = [
            (
                3u8,
                P2pHandshakePacket::HolePunchProbe {
                    sender: alice.address(),
                },
            ),
            (
                8,
                P2pHandshakePacket::Init {
                    cookie: [0xc0; 8],
                    init: init.clone(),
                },
            ),
            (5, P2pHandshakePacket::Resp(resp)),
            (6, P2pHandshakePacket::InitiatorAuth(flight3)),
            (7, P2pHandshakePacket::ResponderAuth(flight4)),
        ];
        for (tag, packet) in &packets {
            let tag = *tag;
            let bytes = packet.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(P2pHandshakePacket::decode(&bytes).as_ref(), Some(packet));
            if tag == 3 {
                continue;
            }
            // A flight is never read as another flight, and never under a retired tag.
            // (Flights 3 and 4 share a layout; what tells them apart is what was signed.)
            for other in (1u8..=12).filter(|t| *t != tag) {
                let mut retagged = bytes.clone();
                retagged[0] = other;
                let both_auth = (6..=7).contains(&tag) && (6..=7).contains(&other);
                assert_eq!(P2pHandshakePacket::decode(&retagged).is_some(), both_auth);
            }
            // Nor with any other version in its version byte (after flight 1's cookie).
            let version_at = if tag == 8 { 9 } else { 1 };
            for version in [0u8, 1, 3] {
                let mut reversioned = bytes.clone();
                reversioned[version_at] = version;
                assert!(P2pHandshakePacket::decode(&reversioned).is_none());
            }
        }

        // Version-1 flights (tags 1 and 2, 6,674 and 6,578 bytes) are dropped whatever they
        // hold, as is any packet under those tags, and flight 1 without a cookie (tag 4).
        assert_eq!(P2pHandshakePacket::RETIRED_TAGS, [1, 2, 4]);
        let mut uncookied = vec![4u8];
        uncookied.extend_from_slice(&init.to_bytes());
        assert!(P2pHandshakePacket::decode(&uncookied).is_none());
        for (tag, len) in [(1u8, 6_674usize), (2, 6_578)] {
            for fill in [0u8, 2, 0x5a] {
                let mut old = vec![fill; 1 + len];
                old[0] = tag;
                assert!(P2pHandshakePacket::decode(&old).is_none());
            }
            for (_, packet) in &packets {
                let mut as_old = packet.encode();
                as_old[0] = tag;
                assert!(P2pHandshakePacket::decode(&as_old).is_none());
            }
        }
    }

    /// Receives until the endpoint has been quiet for its read timeout, handling the cookie
    /// requests and replies that never surface as packets.
    fn pump(at: &mut UdpQuicEndpoint) {
        while at.recv_packet().is_ok() {}
    }

    /// Flight 1 from `src` as the node handles it: dropped unless it echoes the cookie the
    /// endpoint hands `src`, and only then answered.
    fn responder_on_flight1(
        endpoint: &UdpQuicEndpoint,
        inbound: &mut InboundHandshakes,
        local: &PeerIdentity,
        src: SocketAddr,
        packet: &P2pHandshakePacket,
        entropy: &[u8; 32],
    ) -> Option<HandshakeResp> {
        let P2pHandshakePacket::Init { cookie, init } = packet else {
            return None;
        };
        if !endpoint.verify_cookie(src, cookie) {
            return None;
        }
        inbound.on_init(local, src, init, entropy, Instant::now())
    }

    #[test]
    fn the_four_flights_cross_real_udp_with_fragmentation() {
        let timeout = Duration::from_millis(300);
        let mut a = UdpQuicEndpoint::bind_loopback(0xa11c, timeout).unwrap();
        let mut b = UdpQuicEndpoint::bind_loopback(0xb0b0, timeout).unwrap();
        let (addr_a, addr_b) = (a.local_addr(), b.local_addr());
        let alice = PeerIdentity::from_seed([0xa4; 32]);
        let bob = PeerIdentity::from_seed([0xb4; 32]);
        let mut inbound = InboundHandshakes::new(net());

        let send = |from: &mut UdpQuicEndpoint, to: SocketAddr, packet: &P2pHandshakePacket| {
            from.send_1rtt_raw(to, ChannelTag::P2pHandshake, &packet.encode())
                .unwrap();
        };
        let recv = |at: &mut UdpQuicEndpoint, from: SocketAddr| {
            let (src, pkt) = at.recv_packet().unwrap();
            assert_eq!(src, from);
            let frame = pkt.frame;
            assert_eq!(frame.channel, ChannelTag::P2pHandshake);
            P2pHandshakePacket::decode(&frame.payload).unwrap()
        };

        // Alice first asks Bob for a cookie: one full datagram out, 20 bytes back.
        assert!(a.peer_cookie(&addr_b).is_none());
        assert!(a.request_cookie(addr_b).unwrap());
        assert!(!a.request_cookie(addr_b).unwrap(), "asked again at once");
        pump(&mut b);
        pump(&mut a);
        let cookie = a.peer_cookie(&addr_b).expect("Bob's cookie");

        // Flight 1 is two datagrams, flight 2 is one, and smaller than flight 1. Neither side
        // is an authenticated peer of the other until the handshake is done: every fragment
        // gets through on cookies alone.
        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let flight1 = P2pHandshakePacket::Init { cookie, init };
        assert!(wire_len(&flight1) > MAX_DATAGRAM_BYTES);
        assert!(wire_len(&flight1) <= 2 * MAX_DATAGRAM_BYTES);
        send(&mut a, addr_b, &flight1);
        let flight1 = recv(&mut b, addr_a);
        let resp =
            responder_on_flight1(&b, &mut inbound, &bob, addr_a, &flight1, &[2; 32]).unwrap();
        let flight2 = P2pHandshakePacket::Resp(resp);
        assert!(wire_len(&flight2) <= MAX_DATAGRAM_BYTES);
        assert!(wire_len(&flight2) < wire_len(&flight1));
        send(&mut b, addr_a, &flight2);
        let P2pHandshakePacket::Resp(resp) = recv(&mut a, addr_b) else {
            panic!("expected flight 2");
        };

        // Flights 3 and 4 are five datagrams each.
        let flight3 = P2pHandshakePacket::InitiatorAuth(state.answer(&alice, &resp).unwrap());
        assert!(wire_len(&flight3) > 4 * MAX_DATAGRAM_BYTES);
        assert!(wire_len(&flight3) <= 5 * MAX_DATAGRAM_BYTES);
        send(&mut a, addr_b, &flight3);
        let P2pHandshakePacket::InitiatorAuth(auth) = recv(&mut b, addr_a) else {
            panic!("expected flight 3");
        };
        let (mut bob_cipher, reply, alice_seen) = inbound
            .on_auth(&bob, addr_a, &auth, Instant::now())
            .unwrap();
        assert_eq!(alice_seen.address(), alice.address());
        b.mark_peer_authenticated(addr_a);
        let flight4 = P2pHandshakePacket::ResponderAuth(reply);
        // The answer to a proven flight 3 is no bigger than the flight itself.
        assert_eq!(wire_len(&flight4), wire_len(&flight3));
        // Bob holds Alice's cookie from her fragments, so flight 4 gets through to her at once.
        send(&mut b, addr_a, &flight4);
        let P2pHandshakePacket::ResponderAuth(auth) = recv(&mut a, addr_b) else {
            panic!("expected flight 4");
        };
        let (mut alice_cipher, bob_seen) = state.finish(&alice, &auth).unwrap();
        assert_eq!(bob_seen.address(), bob.address());
        a.mark_peer_authenticated(addr_b);

        // The session carries traffic both ways over the same sockets.
        let sealed = alice_cipher.seal(b"over-the-wire");
        a.send_1rtt_raw(addr_b, ChannelTag::P2pEncryptedMesh, &sealed)
            .unwrap();
        let (_, pkt) = b.recv_packet().unwrap();
        assert_eq!(
            bob_cipher.open(&pkt.frame.payload).unwrap(),
            b"over-the-wire"
        );
        let sealed = bob_cipher.seal(b"and-back");
        b.send_1rtt_raw(addr_a, ChannelTag::P2pEncryptedMesh, &sealed)
            .unwrap();
        let (_, pkt) = a.recv_packet().unwrap();
        assert_eq!(alice_cipher.open(&pkt.frame.payload).unwrap(), b"and-back");
    }

    /// A responder flooded with flight 1s from forged addresses spends nothing on them: their
    /// fragments carry no valid cookie, so no reassembly starts, no packet reaches the
    /// handshake, and no key exchange runs. A flight 1 that does arrive whole (here, as if from
    /// an address that is an authenticated peer) still needs the cookie of its address. A real
    /// handshake completes in the middle of the flood.
    #[test]
    fn a_real_handshake_completes_while_thousands_of_forged_flight_ones_arrive() {
        let timeout = Duration::from_millis(300);
        let mut a = UdpQuicEndpoint::bind_loopback(0xa15c, timeout).unwrap();
        let mut b = UdpQuicEndpoint::bind_loopback(0xb15c, timeout).unwrap();
        let (addr_a, addr_b) = (a.local_addr(), b.local_addr());
        let alice = PeerIdentity::from_seed([0xa5; 32]);
        let bob = PeerIdentity::from_seed([0xb5; 32]);
        let mallory = PeerIdentity::from_seed([0x4e; 32]);
        let mut inbound = InboundHandshakes::new(net());

        // Mallory's flight 1, behind every cookie she can think of, as the fragments an
        // endpoint would send without a cookie from Bob.
        let mut forged_fragments = Vec::new();
        for i in 0..8u8 {
            let (_, init) = InitiatorHandshake::start(&mallory, &net(), &[i; 32]);
            let packet = QuicPacket {
                connection_id: 0x4e,
                packet_number: 1,
                frame: WireFrame {
                    channel: ChannelTag::P2pHandshake,
                    payload: P2pHandshakePacket::Init {
                        cookie: [i; 8],
                        init,
                    }
                    .encode(),
                },
            }
            .encode();
            let cookies = crate::transport::FragmentCookies {
                echo: [i; 8],
                ret: [!i; 8],
            };
            forged_fragments
                .extend(crate::transport::fragment_packet(u64::from(i), cookies, &packet).unwrap());
        }
        let flood = |b: &mut UdpQuicEndpoint, round: u32| {
            for n in 0..1_000u32 {
                let src = addr(0x10_0000 + round * 1_000 + n, 4000 + (n % 50) as u16);
                let f = &forged_fragments[n as usize % forged_fragments.len()];
                assert!(b.on_datagram(src, f, Instant::now()).is_none());
            }
            assert_eq!(b.reassembler.pending_count(), 0);
        };

        flood(&mut b, 0);
        assert!(a.request_cookie(addr_b).unwrap());
        pump(&mut b);
        flood(&mut b, 1);
        pump(&mut a);
        let cookie = a.peer_cookie(&addr_b).unwrap();

        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        a.send_1rtt_raw(
            addr_b,
            ChannelTag::P2pHandshake,
            &P2pHandshakePacket::Init { cookie, init }.encode(),
        )
        .unwrap();
        flood(&mut b, 2);
        let (src, pkt) = b.recv_packet().unwrap();
        assert_eq!(src, addr_a);
        let flight1 = P2pHandshakePacket::decode(&pkt.frame.payload).unwrap();
        flood(&mut b, 3);

        // Whole forged flight 1s, as if from authenticated peers' addresses, with the cookie of
        // another address or none: no answer and no state.
        let other_cookie = b.cookie_for(addr(1, 1));
        for n in 0..500u32 {
            let src = addr(0x20_0000 + n, 9000);
            let (_, init) = InitiatorHandshake::start(&mallory, &net(), &[n as u8; 32]);
            for cookie in [other_cookie, [0u8; 8], cookie] {
                let forged = P2pHandshakePacket::Init {
                    cookie,
                    init: init.clone(),
                };
                assert!(
                    responder_on_flight1(&b, &mut inbound, &bob, src, &forged, &[3; 32]).is_none()
                );
            }
        }
        assert!(inbound.is_empty());

        let resp =
            responder_on_flight1(&b, &mut inbound, &bob, addr_a, &flight1, &[4; 32]).unwrap();
        assert_eq!(inbound.len(), 1);
        b.send_1rtt_raw(
            addr_a,
            ChannelTag::P2pHandshake,
            &P2pHandshakePacket::Resp(resp).encode(),
        )
        .unwrap();
        let (_, pkt) = a.recv_packet().unwrap();
        let Some(P2pHandshakePacket::Resp(resp)) = P2pHandshakePacket::decode(&pkt.frame.payload)
        else {
            panic!("expected flight 2");
        };
        let flight3 = state.answer(&alice, &resp).unwrap();
        a.send_1rtt_raw(
            addr_b,
            ChannelTag::P2pHandshake,
            &P2pHandshakePacket::InitiatorAuth(flight3).encode(),
        )
        .unwrap();
        flood(&mut b, 4);
        let (_, pkt) = b.recv_packet().unwrap();
        let Some(P2pHandshakePacket::InitiatorAuth(auth)) =
            P2pHandshakePacket::decode(&pkt.frame.payload)
        else {
            panic!("expected flight 3");
        };
        let (_, flight4, seen) = inbound
            .on_auth(&bob, addr_a, &auth, Instant::now())
            .unwrap();
        assert_eq!(seen.address(), alice.address());
        b.send_1rtt_raw(
            addr_a,
            ChannelTag::P2pHandshake,
            &P2pHandshakePacket::ResponderAuth(flight4).encode(),
        )
        .unwrap();
        let (_, pkt) = a.recv_packet().unwrap();
        let Some(P2pHandshakePacket::ResponderAuth(auth)) =
            P2pHandshakePacket::decode(&pkt.frame.payload)
        else {
            panic!("expected flight 4");
        };
        let (_, bob_seen) = state.finish(&alice, &auth).unwrap();
        assert_eq!(bob_seen.address(), bob.address());
        assert_eq!(b.reassembler.pending_count(), 0);
    }
}
