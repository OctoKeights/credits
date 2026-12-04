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

//! Connecting two peers behind home routers: the plan, the probes and the relay that pairs them.

use super::*;

/// Coordinated 2-packet UDP hole-punch instruction sent by a common public introducer to each
/// home-NAT peer:
/// - **Packet #1** opens the outbound/inbound NAT state-table mapping on the local home router.
/// - **Packet #2** traverses the remote router's freshly opened pinhole to complete direct P2P!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolePunchPlan {
    pub session_nonce: u64,
    pub target_peer: Address,
    pub target_static_x25519: [u8; 32],
    pub target_external_addr: SocketAddr,
    pub probe_packets: u8,
    pub retry_spacing_ms: u16,
}

#[inline]
pub(super) fn is_valid_hole_punch_target(addr: &SocketAddr) -> bool {
    addr.port() != 0
        && (crate::dht::is_public_ip(&addr.ip()) || (cfg!(test) && addr.ip().is_loopback()))
}

impl HolePunchPlan {
    pub const DEFAULT_PROBE_PACKETS: u8 = 2;
    pub const MAX_PROBE_PACKETS: u8 = 8;
    pub const DEFAULT_RETRY_SPACING_MS: u16 = 25;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(98);
        out.extend_from_slice(&HOLE_PUNCH_PLAN_MAGIC);
        out.extend_from_slice(&self.session_nonce.to_le_bytes());
        out.extend_from_slice(self.target_peer.as_bytes());
        out.extend_from_slice(&self.target_static_x25519);
        crate::dht::encode_socket_addr(&self.target_external_addr, &mut out);
        out.push(self.probe_packets);
        out.extend_from_slice(&self.retry_spacing_ms.to_le_bytes());
        out
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 86 || bytes[0..4] != HOLE_PUNCH_PLAN_MAGIC {
            return None;
        }
        let session_nonce = u64::from_le_bytes(bytes[4..12].try_into().ok()?);
        let target_peer = Address::from_bytes(bytes[12..44].try_into().ok()?);
        let target_static_x25519: [u8; 32] = bytes[44..76].try_into().ok()?;
        let mut pos = 76usize;
        let target_external_addr = crate::dht::decode_socket_addr(bytes, &mut pos)?;
        if !is_valid_hole_punch_target(&target_external_addr) {
            return None;
        }
        if pos + 3 != bytes.len() {
            return None;
        }
        let probe_packets = bytes[pos];
        if probe_packets == 0 || probe_packets > Self::MAX_PROBE_PACKETS {
            return None;
        }
        let retry_spacing_ms = u16::from_le_bytes(bytes[pos + 1..pos + 3].try_into().ok()?);
        Some(Self {
            session_nonce,
            target_peer,
            target_static_x25519,
            target_external_addr,
            probe_packets,
            retry_spacing_ms,
        })
    }

    /// Builds an authenticated 53-byte hole-punch probe payload (`seq in 0..probe_packets`).
    #[must_use]
    pub fn encode_probe_payload(&self, sender_address: &Address, seq: u8) -> [u8; 53] {
        let mut buf = [0u8; 53];
        buf[0..4].copy_from_slice(&HOLE_PUNCH_PROBE_MAGIC);
        buf[4..12].copy_from_slice(&self.session_nonce.to_le_bytes());
        buf[12..44].copy_from_slice(sender_address.as_bytes());
        buf[44] = seq;
        let tag = domain_hash(
            "XCR.SERVERLESS.HOLE_PUNCH_PROBE.V1",
            &[&buf[..45], self.target_peer.as_bytes()],
        );
        buf[45..53].copy_from_slice(&tag.0[..8]);
        buf
    }

    /// Verifies an incoming hole-punch probe payload intended for `local_address`, returning
    /// `(remote_sender_address, probe_seq)` if valid.
    #[must_use]
    pub fn verify_probe_payload(
        payload: &[u8],
        local_address: &Address,
        expected_session_nonce: Option<u64>,
    ) -> Option<(Address, u64, u8)> {
        if payload.len() != 53 || payload[0..4] != HOLE_PUNCH_PROBE_MAGIC {
            return None;
        }
        let nonce = u64::from_le_bytes(payload[4..12].try_into().ok()?);
        if let Some(exp) = expected_session_nonce
            && nonce != exp
        {
            return None;
        }
        let sender = Address::from_bytes(payload[12..44].try_into().ok()?);
        let seq = payload[44];
        let expected_tag = domain_hash(
            "XCR.SERVERLESS.HOLE_PUNCH_PROBE.V1",
            &[&payload[..45], local_address.as_bytes()],
        );
        if !ct_eq_slice(&payload[45..53], &expected_tag.0[..8]) {
            return None;
        }
        Some((sender, nonce, seq))
    }

    /// Executes the UDP punch burst (`2..=8` packets) over `endpoint` (`ChannelTag::P2pHandshake`).
    pub fn execute_punch(
        &self,
        endpoint: &mut UdpQuicEndpoint,
        local_address: &Address,
    ) -> io::Result<usize> {
        if !is_valid_hole_punch_target(&self.target_external_addr) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hole-punch target must be a routable public IP address",
            ));
        }
        let count = self.probe_packets.clamp(2, Self::MAX_PROBE_PACKETS);
        let mut sent = 0usize;
        for seq in 0..count {
            let probe = self.encode_probe_payload(local_address, seq);
            endpoint.send_1rtt_raw(self.target_external_addr, ChannelTag::P2pHandshake, &probe)?;
            sent += 1;
        }
        Ok(sent)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct RegisteredNatPeer {
    pub(super) descriptor: PeerDescriptor,
    pub(super) topology: NatTopology,
    pub(super) order: u64,
}

impl RegisteredNatPeer {
    pub(super) fn punchable_external_addr(&self) -> Option<SocketAddr> {
        let addr = match self.topology {
            NatTopology::PublicDirect(addr) => Some(addr),
            NatTopology::EndpointIndependentCone {
                external_mapped, ..
            } => Some(external_mapped),
            NatTopology::Unknown | NatTopology::SymmetricNatRelayRequired { .. } => None,
        }?;
        is_valid_hole_punch_target(&addr).then_some(addr)
    }
}

/// Maximum peers tracked concurrently by [`HolePunchRelay`].
pub const MAX_HOLE_PUNCH_RELAY_PEERS: usize = 4_096;

/// Rendezvous coordinator hosted implicitly by any public peer to introduce two home-NAT peers
/// whose [`NatDetector`] classifications support direct UDP hole-punching (`EndpointIndependentCone`
/// or `PublicDirect`).
pub struct HolePunchRelay {
    pub(super) peers: BTreeMap<[u8; 32], RegisteredNatPeer>,
    pub(super) relay_salt: [u8; 32],
    pub(super) next_counter: u64,
    pub(super) next_order: u64,
}

impl Default for HolePunchRelay {
    fn default() -> Self {
        Self::new()
    }
}

impl HolePunchRelay {
    pub const MAX_PEERS: usize = MAX_HOLE_PUNCH_RELAY_PEERS;

    #[must_use]
    pub fn new() -> Self {
        let mut relay_salt = [0u8; 32];
        os_random_fill(&mut relay_salt);
        Self {
            peers: BTreeMap::new(),
            relay_salt,
            next_counter: 1,
            next_order: 1,
        }
    }

    #[inline]
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Registers or updates a connected peer's descriptor and classified [`NatTopology`].
    pub fn register_peer(&mut self, descriptor: PeerDescriptor, topology: NatTopology) {
        if !self.peers.contains_key(&descriptor.address.0) && self.peers.len() >= Self::MAX_PEERS {
            let evict_key = self
                .peers
                .iter()
                .filter(|(_, entry)| entry.punchable_external_addr().is_none())
                .min_by_key(|(_, entry)| entry.order)
                .or_else(|| self.peers.iter().min_by_key(|(_, entry)| entry.order))
                .map(|(k, _)| *k);
            if let Some(k) = evict_key {
                self.peers.remove(&k);
            }
        }
        let order = self.next_order;
        self.next_order = self.next_order.wrapping_add(1);
        self.peers.insert(
            descriptor.address.0,
            RegisteredNatPeer {
                descriptor,
                topology,
                order,
            },
        );
    }

    /// Registers a peer directly from its [`NatDetector`] reflection history.
    pub fn register_from_detector(&mut self, descriptor: PeerDescriptor, detector: &NatDetector) {
        self.register_peer(descriptor, detector.classify());
    }

    /// Produces simultaneous `(plan_for_a, plan_for_b)` 2-packet UDP hole-punch instructions when
    /// both `peer_a` and `peer_b` have consistent endpoint-independent external mappings.
    ///
    /// Returns `None` if either peer is unknown or behind an unpunchable `SymmetricNatRelayRequired`.
    pub fn coordinate_pair(
        &mut self,
        peer_a: &Address,
        peer_b: &Address,
    ) -> Option<(HolePunchPlan, HolePunchPlan)> {
        if peer_a == peer_b {
            return None;
        }
        let entry_a = *self.peers.get(&peer_a.0)?;
        let entry_b = *self.peers.get(&peer_b.0)?;
        let ext_a = entry_a.punchable_external_addr()?;
        let ext_b = entry_b.punchable_external_addr()?;

        let ctr = self.next_counter;
        self.next_counter = self.next_counter.wrapping_add(1);
        let nonce_hash = domain_hash(
            "XCR.SERVERLESS.HOLE_PUNCH_NONCE.V1",
            &[
                &self.relay_salt,
                &ctr.to_le_bytes(),
                peer_a.as_bytes(),
                peer_b.as_bytes(),
            ],
        );
        let session_nonce = u64::from_le_bytes(nonce_hash.0[..8].try_into().ok()?);

        let plan_for_a = HolePunchPlan {
            session_nonce,
            target_peer: entry_b.descriptor.address,
            target_static_x25519: entry_b.descriptor.static_x25519,
            target_external_addr: ext_b,
            probe_packets: HolePunchPlan::DEFAULT_PROBE_PACKETS,
            retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
        };
        let plan_for_b = HolePunchPlan {
            session_nonce,
            target_peer: entry_a.descriptor.address,
            target_static_x25519: entry_a.descriptor.static_x25519,
            target_external_addr: ext_a,
            probe_packets: HolePunchPlan::DEFAULT_PROBE_PACKETS,
            retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
        };
        Some((plan_for_a, plan_for_b))
    }
}
