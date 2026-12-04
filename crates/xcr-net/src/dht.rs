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

//! **Kademlia 256-Bit XOR Routing Table**, **STUN-Style External NAT Topology Detector**,
//! and **UDP Hole-Punching Rendezvous Coordinator** (`Stage 1` Open-Internet P2P Layer).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use xcr_types::Address;

/// Maximum peers retained per Kademlia prefix bucket (`k = 16`).
pub const K_BUCKET_SIZE: usize = 16;

pub use xcr_wire::peer::{PeerDescriptor, decode_socket_addr, encode_socket_addr};

/// Computes the 256-bit Kademlia XOR distance `a ^ b`.
pub fn xor_distance(a: &Address, b: &Address) -> [u8; 32] {
    let mut dist = [0u8; 32];
    for i in 0..32 {
        dist[i] = a.0[i] ^ b.0[i];
    }
    dist
}

/// Returns the Kademlia bucket index (`0..256` by common prefix length), or `None` if `a == b`.
#[inline]
pub fn bucket_index(local: &Address, remote: &Address) -> Option<usize> {
    for i in 0..32 {
        let diff = local.0[i] ^ remote.0[i];
        if diff != 0 {
            let leading = i * 8 + diff.leading_zeros() as usize;
            return Some(255 - leading);
        }
    }
    None
}

/// Kademlia 256-bucket XOR routing table for decentralized peer discovery without central servers.
#[derive(Clone, Debug)]
pub struct KademliaRoutingTable {
    local_address: Address,
    buckets: Vec<Vec<PeerDescriptor>>,
}

/// Maximum public peers sharing the same IPv4 `/16` or IPv6 `/32` subnet in a single Kademlia bucket.
pub const MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET: usize = 2;

impl KademliaRoutingTable {
    pub fn new(local_address: Address) -> Self {
        Self {
            local_address,
            buckets: vec![Vec::new(); 256],
        }
    }

    #[inline]
    pub const fn local_address(&self) -> Address {
        self.local_address
    }

    /// Looks up a known peer in its exact Kademlia XOR bucket in `O(1)` (`<= 16` entries).
    #[inline]
    pub fn get_peer(&self, addr: &Address) -> Option<PeerDescriptor> {
        let idx = bucket_index(&self.local_address, addr)?;
        self.buckets[idx]
            .iter()
            .find(|p| &p.address == addr)
            .copied()
    }

    /// Inserts or refreshes `peer` in its corresponding XOR distance bucket, enforcing per-bucket
    /// subnet diversity (`<= 2` public peers per `/16` IPv4 or `/32` IPv6) while allowing unlimited
    /// loopback/private addresses for local multi-node mesh tests.
    pub fn upsert_peer(&mut self, peer: PeerDescriptor) -> bool {
        let Some(idx) = bucket_index(&self.local_address, &peer.address) else {
            return false; // Ignore self
        };
        let bucket = &mut self.buckets[idx];
        let peer_ip = peer.socket_addr.ip();
        let public = is_public_ip(&peer_ip);
        let peer_range = network_range(&peer_ip);

        if let Some(existing_pos) = bucket.iter().position(|p| p.address == peer.address) {
            if public {
                let others_in_range = bucket
                    .iter()
                    .enumerate()
                    .filter(|(i, p)| {
                        *i != existing_pos
                            && is_public_ip(&p.socket_addr.ip())
                            && network_range(&p.socket_addr.ip()) == peer_range
                    })
                    .count();
                if others_in_range >= MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET {
                    return false;
                }
            }
            bucket[existing_pos] = peer;
            return true;
        }

        if bucket.len() >= K_BUCKET_SIZE {
            return false;
        }
        if public {
            let same_range_count = bucket
                .iter()
                .filter(|p| {
                    is_public_ip(&p.socket_addr.ip())
                        && network_range(&p.socket_addr.ip()) == peer_range
                })
                .count();
            if same_range_count >= MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET {
                return false;
            }
        }
        bucket.push(peer);
        true
    }

    /// Returns up to `limit` known peers closest in XOR metric to `target`.
    pub fn closest_peers(&self, target: &Address, limit: usize) -> Vec<PeerDescriptor> {
        if limit == 0 {
            return Vec::new();
        }
        let mut all = self.all_peers();
        if all.len() > limit {
            all.select_nth_unstable_by_key(limit, |p| xor_distance(&p.address, target));
            all.truncate(limit);
        }
        all.sort_unstable_by_key(|p| xor_distance(&p.address, target));
        all
    }

    pub fn all_peers(&self) -> Vec<PeerDescriptor> {
        let mut out = Vec::with_capacity(self.peer_count());
        for b in &self.buckets {
            out.extend_from_slice(b);
        }
        out
    }

    pub fn peer_count(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }
}

/// Detected home/cloud router NAT mapping behavior learned from remote STUN-style peer reflections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatTopology {
    Unknown,
    /// Local bind address matches externally observed IP:port (direct public server).
    PublicDirect(SocketAddr),
    /// Multiple peers observe the same consistent mapped IP:port -> supports direct UDP Hole-Punching!
    EndpointIndependentCone {
        local_bind: SocketAddr,
        external_mapped: SocketAddr,
    },
    /// Different peers observe different outbound ports -> requires `EdgeRelay` forwarding.
    SymmetricNatRelayRequired {
        latest_observed: SocketAddr,
    },
}

/// Maximum distinct reporter peer observations retained by [`NatDetector`].
pub const MAX_NAT_OBSERVATIONS: usize = 64;

/// Tracks STUN-style `observed_addr` reflections returned in `Pong` frames from distinct peers.
#[derive(Clone, Debug)]
pub struct NatDetector {
    local_bind: SocketAddr,
    observations: BTreeMap<SocketAddr, SocketAddr>,
    order: Vec<SocketAddr>,
}

impl NatDetector {
    pub const MAX_OBSERVATIONS: usize = MAX_NAT_OBSERVATIONS;

    pub const fn new(local_bind: SocketAddr) -> Self {
        Self {
            local_bind,
            observations: BTreeMap::new(),
            order: Vec::new(),
        }
    }

    #[inline]
    pub fn observation_count(&self) -> usize {
        self.observations.len()
    }

    pub fn record_observation(
        &mut self,
        reporter_peer: SocketAddr,
        observed_external: SocketAddr,
    ) -> NatTopology {
        if let Some(pos) = self.order.iter().position(|&r| r == reporter_peer) {
            self.order.remove(pos);
        } else if self.observations.len() >= Self::MAX_OBSERVATIONS {
            let oldest = self.order.remove(0);
            self.observations.remove(&oldest);
        }
        self.observations.insert(reporter_peer, observed_external);
        self.order.push(reporter_peer);
        self.classify()
    }

    pub fn classify(&self) -> NatTopology {
        let Some(&first) = self.observations.values().next() else {
            return NatTopology::Unknown;
        };
        if self
            .observations
            .values()
            .all(|&obs| obs == self.local_bind)
        {
            return NatTopology::PublicDirect(self.local_bind);
        }
        if self.observations.values().all(|&obs| obs == first) {
            NatTopology::EndpointIndependentCone {
                local_bind: self.local_bind,
                external_mapped: first,
            }
        } else {
            let latest = self
                .order
                .last()
                .and_then(|r| self.observations.get(r))
                .copied()
                .unwrap_or(first);
            NatTopology::SymmetricNatRelayRequired {
                latest_observed: latest,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kademlia_xor_ordering_and_nat_cone_vs_symmetric_detection() {
        let local = Address::from_bytes([0x00; 32]);
        let mut dht = KademliaRoutingTable::new(local);

        let p_near = PeerDescriptor {
            address: Address::from_bytes([0x01; 32]),
            static_x25519: [1; 32],
            socket_addr: "127.0.0.1:9001".parse().unwrap(),
        };
        let p_far = PeerDescriptor {
            address: Address::from_bytes([0xff; 32]),
            static_x25519: [2; 32],
            socket_addr: "127.0.0.1:9002".parse().unwrap(),
        };
        assert!(dht.upsert_peer(p_far));
        assert!(dht.upsert_peer(p_near));

        let closest = dht.closest_peers(&local, 2);
        assert_eq!(closest[0].address, p_near.address);
        assert_eq!(closest[1].address, p_far.address);

        // NAT classification:
        let bind: SocketAddr = "192.168.1.25:9400".parse().unwrap();
        let mut nat = NatDetector::new(bind);
        let ext1: SocketAddr = "203.0.113.9:51200".parse().unwrap();
        let r1: SocketAddr = "198.51.100.1:9400".parse().unwrap();
        let r2: SocketAddr = "198.51.100.2:9400".parse().unwrap();

        assert_eq!(
            nat.record_observation(r1, ext1),
            NatTopology::EndpointIndependentCone {
                local_bind: bind,
                external_mapped: ext1
            }
        );
        assert_eq!(
            nat.record_observation(r2, ext1),
            NatTopology::EndpointIndependentCone {
                local_bind: bind,
                external_mapped: ext1
            }
        );

        // A third reporter sees a different NAT port -> Symmetric NAT!
        let ext_sym: SocketAddr = "203.0.113.9:51999".parse().unwrap();
        let r3: SocketAddr = "198.51.100.3:9400".parse().unwrap();
        assert_eq!(
            nat.record_observation(r3, ext_sym),
            NatTopology::SymmetricNatRelayRequired {
                latest_observed: ext_sym
            }
        );
    }

    #[test]
    fn sybil_public_subnet_flood_capped_per_bucket_while_loopback_mesh_stays_unlimited() {
        let local = Address::from_bytes([0x00; 32]);
        let mut public_dht = KademliaRoutingTable::new(local);

        // All addresses with `byte[0] >= 0x80` map to Kademlia bucket 255 (`leading_zeros == 0`).
        // Attempt to flood bucket 255 with 20 Sybil peers inside `203.0.0.0/16`:
        let mut accepted_in_same_slash16 = 0usize;
        for i in 0..20u8 {
            let mut id = [0u8; 32];
            id[0] = 0x80;
            id[31] = i;
            let peer = PeerDescriptor {
                address: Address::from_bytes(id),
                static_x25519: [i; 32],
                socket_addr: SocketAddr::from(([203, 0, i, 10 + i], 9501)),
            };
            if public_dht.upsert_peer(peer) {
                accepted_in_same_slash16 += 1;
            }
        }
        assert_eq!(
            accepted_in_same_slash16,
            MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET
        );
        assert_eq!(public_dht.peer_count(), 2);

        // Also enforce `<= 2` per IPv6 `/32` (`2001:4860::/32`) in the same bucket:
        let mut accepted_v6 = 0usize;
        for i in 0..8u8 {
            let mut id = [0u8; 32];
            id[0] = 0xc0;
            id[31] = i;
            let addr: SocketAddr = format!("[2001:4860:{i}::1]:9501").parse().unwrap();
            let peer = PeerDescriptor {
                address: Address::from_bytes(id),
                static_x25519: [0x50 + i; 32],
                socket_addr: addr,
            };
            if public_dht.upsert_peer(peer) {
                accepted_v6 += 1;
            }
        }
        assert_eq!(accepted_v6, MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET);
        assert_eq!(public_dht.peer_count(), 4);

        // Distinct `/16` public subnets can still populate the rest of bucket 255 cleanly:
        let mut diverse_peer_id = [0u8; 32];
        diverse_peer_id[0] = 0x90;
        let diverse_peer = PeerDescriptor {
            address: Address::from_bytes(diverse_peer_id),
            static_x25519: [0xaa; 32],
            socket_addr: "149.112.112.7:9501".parse().unwrap(),
        };
        assert!(public_dht.upsert_peer(diverse_peer));
        // Updating `diverse_peer`'s socket into an already-saturated `/16` (`203.0.x.x`) is refused:
        let mut hijacked = diverse_peer;
        hijacked.socket_addr = "203.0.99.99:9501".parse().unwrap();
        assert!(!public_dht.upsert_peer(hijacked));
        // IPv4-mapped IPv6 inside the same saturated `/16` (`::ffff:203.0.88.88`) is also refused:
        hijacked.socket_addr = "[::ffff:203.0.88.88]:9501".parse().unwrap();
        assert!(!public_dht.upsert_peer(hijacked));

        // Meanwhile, `127.0.0.1` local mesh tests can fill an entire `K_BUCKET_SIZE = 16` bucket freely!
        let mut loopback_dht = KademliaRoutingTable::new(local);
        for i in 0..(K_BUCKET_SIZE as u8) {
            let mut id = [0u8; 32];
            id[0] = 0x80;
            id[31] = i;
            let peer = PeerDescriptor {
                address: Address::from_bytes(id),
                static_x25519: [i; 32],
                socket_addr: SocketAddr::from(([127, 0, 0, 1], 19_000 + i as u16)),
            };
            assert!(loopback_dht.upsert_peer(peer));
        }
        assert_eq!(loopback_dht.peer_count(), K_BUCKET_SIZE);
    }
}

/// The network range an address belongs to: an IPv4 /16 or an IPv6 /32. Introductions take only
/// a few peers from any one range, so a single provider or attacker with many addresses in one
/// place can't make up most of what a node or wallet hears about.
pub fn network_range(ip: &IpAddr) -> [u8; 5] {
    let mut ip = *ip;
    if let IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        ip = IpAddr::V4(v4);
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [4, o[0], o[1], 0, 0]
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            [6, o[0], o[1], o[2], o[3]]
        }
    }
}

/// Whether `ip` is reachable from the public internet: not loopback, private, link-local,
/// unspecified, broadcast, multicast, CGNAT (`100.64.0.0/10`), documentation, benchmarking,
/// or IPv6 unique-local. IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are unwrapped first.
pub fn is_public_ip(ip: &IpAddr) -> bool {
    let mut ip = *ip;
    if let IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        ip = IpAddr::V4(v4);
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            let is_benchmarking = o[0] == 198 && (o[1] & 0xfe) == 18;
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_cgnat
                || is_benchmarking)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let first = segs[0];
            let is_documentation = first == 0x2001 && segs[1] == 0x0db8;
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_documentation
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80)
        }
    }
}

/// Up to `limit` of `peers`, shuffled by `entropy`, taking at most `per_range` from any one
/// network range ([`network_range`]); `None` takes any number (for local test networks, where
/// every node shares 127.0.0.1). Duplicates are dropped.
pub fn varied_sample(
    peers: &[SocketAddr],
    limit: usize,
    per_range: Option<usize>,
    entropy: &[u8; 32],
) -> Vec<SocketAddr> {
    let mut keyed: Vec<([u8; 32], SocketAddr)> = peers
        .iter()
        .map(|p| {
            let mut bytes = Vec::with_capacity(19);
            encode_socket_addr(p, &mut bytes);
            (
                xcr_crypto::domain_hash("XCR.P2P.PEER_SAMPLE.V1", &[entropy, &bytes]).0,
                *p,
            )
        })
        .collect();
    keyed.sort();
    keyed.dedup_by(|a, b| a.1 == b.1);
    let mut per: BTreeMap<[u8; 5], usize> = BTreeMap::new();
    let mut out = Vec::new();
    for (_, p) in keyed {
        if out.len() >= limit {
            break;
        }
        let taken = per.entry(network_range(&p.ip())).or_insert(0);
        if per_range.is_some_and(|cap| *taken >= cap) {
            continue;
        }
        *taken += 1;
        out.push(p);
    }
    out
}

#[cfg(test)]
mod sample_tests {
    use super::*;

    #[test]
    fn a_sample_takes_only_a_few_peers_from_any_one_range() {
        // Twenty peers in one /16 and three elsewhere: the sample holds two from the crowded
        // range, and every peer from the others.
        let mut peers: Vec<SocketAddr> = (0..20)
            .map(|i| SocketAddr::from(([203, 0, 113, i as u8], 9501)))
            .collect();
        peers.push(SocketAddr::from(([198, 51, 100, 7], 9501)));
        peers.push(SocketAddr::from(([192, 0, 2, 9], 9501)));
        peers.push("[2001:db8::1]:9501".parse().unwrap());
        let s = varied_sample(&peers, 32, Some(2), &[1; 32]);
        assert_eq!(s.len(), 5);
        let crowded = s
            .iter()
            .filter(|p| p.to_string().starts_with("203.0."))
            .count();
        assert_eq!(crowded, 2);
        // The order depends on the entropy, the members don't (here every range fits).
        let t = varied_sample(&peers, 32, Some(2), &[2; 32]);
        assert_eq!(t.len(), 5);
        // No cap: everything, without duplicates.
        let mut doubled = peers.clone();
        doubled.extend(peers.iter().copied());
        assert_eq!(
            varied_sample(&doubled, 64, None, &[1; 32]).len(),
            peers.len()
        );
        assert_eq!(varied_sample(&peers, 3, None, &[1; 32]).len(), 3);
    }

    #[test]
    fn public_addresses_are_told_apart_from_local_ones() {
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.5",
            "172.16.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "239.255.88.67",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "198.19.255.254",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:203.0.113.9",
        ] {
            assert!(!is_public_ip(&local.parse().unwrap()), "{local}");
        }
        for public in [
            "167.172.203.11",
            "8.8.8.8",
            "100.63.255.254",
            "100.128.0.1",
            "198.17.255.254",
            "198.20.0.1",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public_ip(&public.parse().unwrap()), "{public}");
        }

        // IPv4-mapped IPv6 addresses share the exact `/16` `network_range` of their IPv4 form.
        assert_eq!(
            network_range(&"::ffff:8.8.8.8".parse().unwrap()),
            network_range(&"8.8.8.8".parse().unwrap())
        );
        assert_eq!(
            network_range(&"::ffff:127.0.0.1".parse().unwrap()),
            [4, 127, 0, 0, 0]
        );
    }

    #[test]
    fn nat_detector_caps_observations_at_64() {
        let bind: SocketAddr = "192.168.1.10:9400".parse().unwrap();
        let mut det = NatDetector::new(bind);
        let mapped: SocketAddr = "8.8.4.4:51000".parse().unwrap();
        for i in 0..100u16 {
            let reporter = SocketAddr::from(([1, 1, (i >> 8) as u8, (i & 0xff) as u8], 9501 + i));
            let _ = det.record_observation(reporter, mapped);
            assert!(det.observation_count() <= NatDetector::MAX_OBSERVATIONS);
        }
        assert_eq!(det.observation_count(), 64);
        assert_eq!(
            det.classify(),
            NatTopology::EndpointIndependentCone {
                local_bind: bind,
                external_mapped: mapped,
            }
        );
    }
}
