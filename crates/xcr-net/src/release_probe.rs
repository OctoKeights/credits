//! Every pure decision of the mesh, on fixed inputs, before a node release is signed.
//!
//! Parsers and tables are called on both sides of the line where they flip, including the
//! boundary value. Nothing here binds a UDP socket or dials a DHT router.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, Instant};

use xcr_crypto::{InitiatorHandshake, PeerIdentity, handshake_network_id};
use xcr_types::{Address, Amount, EpochId, Hash32};

use crate::dht::{
    K_BUCKET_SIZE, KademliaRoutingTable, MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET, NatDetector,
    NatTopology, PeerDescriptor, is_public_ip, network_range, varied_sample, xor_distance,
};
use crate::handshake::{
    INBOUND_HANDSHAKE_TTL, InboundHandshakes, MAX_INBOUND_HANDSHAKES, MAX_INBOUND_HANDSHAKES_PER_IP,
};
use crate::multi_transport::{
    LocalityBridgeCommit, MultiTransportPeerRecord, PartitionModeController, SettlementConnectivityMode,
    TransportLocator,
};
use crate::serverless_bootstrap::{
    HolePunchPlan, HolePunchRelay, LAN_RENDEZVOUS_MAGIC, LanRendezvousFrame, MainlineDhtNode,
    MainlineDhtNode6, SECONDS_PER_UTC_DAY, active_rendezvous_info_hashes, decode_krpc_peers_and_nodes,
    encode_announce_peer, encode_find_node, encode_get_peers, encode_get_peers_response,
    encode_get_peers_response_v6, rendezvous_info_hash,
};

use crate::transport::{
    FragmentCookies, FragmentHeader, MAX_DATAGRAM_BYTES, MAX_FRAGMENTED_PACKET_BYTES, QuicPacket,
    canonical_peer_addr, compute_addr_cookie, decode_cookie_reply, decode_cookie_request,
    encode_cookie_reply, encode_cookie_request, fragment_packet, wire_peer_addr,
};
use crate::wallet_peers::{PeerBook, PeerSource};
use crate::{ChannelTag, WireFrame};

/// The mesh's pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    addresses()?;
    dht_table()?;
    nat()?;
    sample()?;
    krpc()?;
    rendezvous()?;
    lan_and_punch()?;
    packets_and_fragments()?;
    locators()?;
    peer_book()?;
    handshakes()?;
    Ok(vec![
        "component xcr-net loopback_private unspecified_refused link_local_refused public_accepted empty_krpc_refused krpc_round_trip truncated_krpc_refused peer_one garbage_refused"
            .to_owned(),
    ])
}

fn decision(name: &str, holds: bool) -> Result<(), String> {
    if holds {
        Ok(())
    } else {
        Err(name.to_owned())
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("probe address")
}

fn sock(text: &str) -> SocketAddr {
    text.parse().expect("probe socket")
}

fn v4(octets: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::from(octets), port))
}

fn addr_bytes(byte: u8) -> Address {
    let mut raw = [0x11; 32];
    raw[31] = byte;
    Address::from_bytes(raw)
}

fn addresses() -> Result<(), String> {
    let refused = [
        "127.0.0.1",
        "127.0.0.0",
        "127.255.255.255",
        "0.0.0.0",
        "169.254.0.0",
        "169.254.1.1",
        "169.254.255.255",
        "10.0.0.0",
        "10.255.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.168.0.0",
        "192.168.255.255",
        "255.255.255.255",
        "224.0.0.0",
        "239.255.255.255",
        "100.64.0.0",
        "100.127.255.255",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "198.18.0.0",
        "198.19.255.255",
        "::1",
        "::",
        "fc00::1",
        "fd00::1",
        "fdff::1",
        "fe80::1",
        "febf::1",
        "ff00::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "::ffff:0.0.0.0",
        "::ffff:169.254.1.1",
        "::ffff:10.0.0.1",
    ];
    for text in refused {
        decision(
            "xcr-net.is_public_ip a loopback, unspecified, link-local or other non-public address was accepted",
            !is_public_ip(&ip(text)),
        )?;
    }
    let accepted = [
        "1.1.1.1",
        "8.8.8.8",
        "100.63.255.255",
        "100.128.0.1",
        "172.15.255.255",
        "172.32.0.1",
        "192.167.255.255",
        "192.169.0.1",
        "198.17.255.255",
        "198.20.0.1",
        "2001:4860:4860::8888",
        "2001:db9::1",
        "fec0::1",
        "fbff::1",
        "fe00::1",
        "::ffff:1.1.1.1",
        "::ffff:8.8.8.8",
    ];
    for text in accepted {
        decision(
            "xcr-net.is_public_ip a public address was refused",
            is_public_ip(&ip(text)),
        )?;
    }
    decision(
        "xcr-net.network_range an IPv4-mapped address did not share its IPv4 range",
        network_range(&ip("::ffff:1.1.1.1")) == network_range(&ip("1.1.1.1"))
            && network_range(&ip("1.1.1.1")) == [4, 1, 1, 0, 0],
    )?;
    decision(
        "xcr-net.network_range an IPv6 /32 was not the first four octets",
        network_range(&ip("2001:4860:4860::8888")) == [6, 0x20, 0x01, 0x48, 0x60],
    )?;
    let (a, b) = (addr_bytes(0), addr_bytes(0));
    decision(
        "xcr-net.xor_distance an address was at a non-zero distance from itself",
        xor_distance(&a, &b) == [0; 32],
    )?;
    let mut far = addr_bytes(0);
    far.0[0] = 0x80;
    decision(
        "xcr-net.bucket_index equal addresses were given a bucket, or the top bit was not bucket 255",
        crate::dht::bucket_index(&a, &a).is_none()
            && crate::dht::bucket_index(&a, &far) == Some(255),
    )?;
    let zero = Address::from_bytes([0; 32]);
    let mut lsb = zero;
    lsb.0[31] = 0x01;
    decision(
        "xcr-net.bucket_index the low bit was not bucket 0",
        crate::dht::bucket_index(&zero, &lsb) == Some(0),
    )?;
    Ok(())
}

fn peer(id: u8, socket: SocketAddr) -> PeerDescriptor {
    PeerDescriptor {
        address: addr_bytes(id),
        static_x25519: [id; 32],
        socket_addr: socket,
    }
}

fn dht_table() -> Result<(), String> {
    let local = Address::from_bytes([0; 32]);
    let mut table = KademliaRoutingTable::new(local);
    decision(
        "xcr-net.dht the local address was inserted as a peer",
        !table.upsert_peer(PeerDescriptor {
            address: local,
            static_x25519: [0; 32],
            socket_addr: sock("127.0.0.1:1"),
        }) && table.peer_count() == 0
            && table.get_peer(&local).is_none(),
    )?;
    let one = peer(1, sock("127.0.0.1:9001"));
    decision(
        "xcr-net.dht one peer was refused",
        table.upsert_peer(one) && table.get_peer(&one.address) == Some(one),
    )?;
    decision(
        "xcr-net.dht a missing peer was returned",
        table.get_peer(&addr_bytes(2)).is_none(),
    )?;
    decision(
        "xcr-net.dht a closest-peer limit of 0 returned peers",
        table.closest_peers(&local, 0).is_empty(),
    )?;
    let mut far_id = [0xff; 32];
    far_id[31] = 9;
    let far = PeerDescriptor {
        address: Address::from_bytes(far_id),
        static_x25519: [9; 32],
        socket_addr: sock("127.0.0.1:9002"),
    };
    decision(
        "xcr-net.dht a second peer was refused",
        table.upsert_peer(far),
    )?;
    let closest = table.closest_peers(&local, 2);
    decision(
        "xcr-net.dht closest peers were not ordered by XOR distance",
        closest.len() == 2 && closest[0].address == one.address,
    )?;

    let mut loopback = KademliaRoutingTable::new(local);
    let mut filled = 0;
    for i in 0..K_BUCKET_SIZE as u8 {
        let mut id = [0u8; 32];
        id[0] = 0x80;
        id[31] = i;
        if loopback.upsert_peer(PeerDescriptor {
            address: Address::from_bytes(id),
            static_x25519: [i; 32],
            socket_addr: v4([127, 0, 0, 1], 10_000 + i as u16),
        }) {
            filled += 1;
        }
    }
    let mut overflow = [0u8; 32];
    overflow[0] = 0x80;
    overflow[31] = 0xff;
    decision(
        "xcr-net.dht a full loopback bucket did not take 16 and refuse the 17th",
        filled == K_BUCKET_SIZE
            && loopback.peer_count() == K_BUCKET_SIZE
            && !loopback.upsert_peer(PeerDescriptor {
                address: Address::from_bytes(overflow),
                static_x25519: [0xff; 32],
                socket_addr: sock("127.0.0.1:10999"),
            }),
    )?;

    let mut public = KademliaRoutingTable::new(local);
    let mut same_range = 0;
    for i in 0..6u8 {
        let mut id = [0u8; 32];
        id[0] = 0x80;
        id[31] = i;
        if public.upsert_peer(PeerDescriptor {
            address: Address::from_bytes(id),
            static_x25519: [i; 32],
            socket_addr: v4([203, 0, 1, i], 9501),
        }) {
            same_range += 1;
        }
    }
    decision(
        "xcr-net.dht a public /16 was not capped at two peers",
        same_range == MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET,
    )?;
    let mut other = [0u8; 32];
    other[0] = 0x80;
    other[30] = 1;
    let diverse = PeerDescriptor {
        address: Address::from_bytes(other),
        static_x25519: [0xaa; 32],
        socket_addr: sock("198.51.100.7:9501"),
    };
    decision(
        "xcr-net.dht a peer from a fresh range was refused",
        public.upsert_peer(diverse),
    )?;
    let mut hijack = diverse;
    hijack.socket_addr = sock("203.0.9.9:9501");
    decision(
        "xcr-net.dht a peer was allowed to move into a full /16",
        !public.upsert_peer(hijack),
    )?;
    hijack.socket_addr = sock("[::ffff:203.0.8.8]:9501");
    decision(
        "xcr-net.dht an IPv4-mapped address slipped into a full /16",
        !public.upsert_peer(hijack),
    )?;

    let mut bytes = Vec::new();
    one.encode_into(&mut bytes);
    let mut pos = 0;
    let decoded = PeerDescriptor::decode_from(&bytes, &mut pos);
    decision(
        "xcr-net.peer_descriptor one peer did not decode, or bytes were left over",
        decoded == Some(one) && pos == bytes.len(),
    )?;
    decision(
        "xcr-net.peer_descriptor an empty buffer decoded as a peer",
        PeerDescriptor::decode_from(&[], &mut 0).is_none(),
    )?;
    decision(
        "xcr-net.peer_descriptor a truncated peer decoded",
        PeerDescriptor::decode_from(&bytes[..20], &mut 0).is_none(),
    )?;
    bytes[64] = 9;
    decision(
        "xcr-net.peer_descriptor garbage in the address family decoded",
        PeerDescriptor::decode_from(&bytes, &mut 0).is_none(),
    )?;
    Ok(())
}

fn nat() -> Result<(), String> {
    let bind = sock("192.168.1.25:9400");
    let mut det = NatDetector::new(bind);
    decision(
        "xcr-net.nat an empty detector was not Unknown",
        det.classify() == NatTopology::Unknown && det.observation_count() == 0,
    )?;
    let r1 = sock("198.51.100.1:9400");
    decision(
        "xcr-net.nat a reflection of the bind address was not PublicDirect",
        det.record_observation(r1, bind) == NatTopology::PublicDirect(bind),
    )?;
    let ext = sock("203.0.113.9:51200");
    let mut cone = NatDetector::new(bind);
    decision(
        "xcr-net.nat one consistent mapping was not an endpoint-independent cone",
        cone.record_observation(r1, ext)
            == NatTopology::EndpointIndependentCone {
                local_bind: bind,
                external_mapped: ext,
            },
    )?;
    let r2 = sock("198.51.100.2:9400");
    decision(
        "xcr-net.nat a second identical mapping left the cone",
        cone.record_observation(r2, ext)
            == NatTopology::EndpointIndependentCone {
                local_bind: bind,
                external_mapped: ext,
            },
    )?;
    let other = sock("203.0.113.9:51999");
    let r3 = sock("198.51.100.3:9400");
    decision(
        "xcr-net.nat a different port was not classified as symmetric",
        cone.record_observation(r3, other)
            == NatTopology::SymmetricNatRelayRequired {
                latest_observed: other,
            },
    )?;
    let again = sock("203.0.113.9:52000");
    decision(
        "xcr-net.nat re-recording a reporter did not make that observation the latest",
        cone.record_observation(r1, again)
            == NatTopology::SymmetricNatRelayRequired {
                latest_observed: again,
            },
    )?;
    let mut capped = NatDetector::new(bind);
    for i in 0..100u16 {
        let reporter = v4([1, 2, (i >> 8) as u8, (i & 0xff) as u8], 1);
        let _ = capped.record_observation(reporter, ext);
        if capped.observation_count() > NatDetector::MAX_OBSERVATIONS {
            return Err("xcr-net.nat kept more than 64 observations".to_owned());
        }
    }
    decision(
        "xcr-net.nat the observation cap was not 64",
        capped.observation_count() == NatDetector::MAX_OBSERVATIONS,
    )?;
    Ok(())
}

fn sample() -> Result<(), String> {
    decision(
        "xcr-net.varied_sample an empty list was not empty",
        varied_sample(&[], 8, Some(2), &[1; 32]).is_empty(),
    )?;
    let one = sock("1.1.1.1:9");
    decision(
        "xcr-net.varied_sample one peer was dropped, or a limit of 0 kept it",
        varied_sample(&[one], 8, Some(2), &[1; 32]) == vec![one]
            && varied_sample(&[one], 0, None, &[1; 32]).is_empty()
            && varied_sample(&[one], 8, Some(0), &[1; 32]).is_empty(),
    )?;
    let mut crowded: Vec<SocketAddr> = (1..8).map(|i| v4([203, 0, 1, i], 9)).collect();
    crowded.push(sock("8.8.8.8:9"));
    let taken = varied_sample(&crowded, 32, Some(2), &[1; 32]);
    let from_range = taken
        .iter()
        .filter(|p| matches!(p.ip(), IpAddr::V4(v) if v.octets()[0] == 203 && v.octets()[1] == 0))
        .count();
    decision(
        "xcr-net.varied_sample more than two peers were taken from one range",
        from_range == 2 && taken.iter().any(|p| *p == sock("8.8.8.8:9")),
    )?;
    let mut doubled = crowded.clone();
    doubled.extend(crowded.iter().copied());
    decision(
        "xcr-net.varied_sample duplicates were kept when there was no range cap",
        varied_sample(&doubled, 64, None, &[1; 32]).len() == crowded.len(),
    )?;
    Ok(())
}

fn bstr(bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("{}:", bytes.len()).into_bytes();
    out.extend_from_slice(bytes);
    out
}

fn krpc_dict(pairs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = vec![b'd'];
    for (k, v) in pairs {
        out.extend(bstr(k));
        out.extend_from_slice(v);
    }
    out.push(b'e');
    out
}

fn krpc() -> Result<(), String> {
    decision(
        "xcr-net.decode_krpc an empty packet decoded",
        decode_krpc_peers_and_nodes(&[]).is_none(),
    )?;
    decision(
        "xcr-net.decode_krpc garbage decoded",
        decode_krpc_peers_and_nodes(b"garbage").is_none()
            && decode_krpc_peers_and_nodes(b"i-0e").is_none()
            && decode_krpc_peers_and_nodes(b"i03e").is_none()
            && decode_krpc_peers_and_nodes(&vec![b'd'; 8_193]).is_none(),
    )?;
    let id = [0x11; 20];
    let info = [0x22; 20];
    let query = encode_get_peers(b"tx", &id, &info);
    let decoded = decode_krpc_peers_and_nodes(&query)
        .ok_or("xcr-net.decode_krpc a get_peers query the encoder built was refused")?;
    decision(
        "xcr-net.decode_krpc a get_peers query did not round-trip",
        decoded.query_method.as_deref() == Some("get_peers")
            && decoded.responder_id == Some(id)
            && decoded.target_or_info_hash == Some(info)
            && decoded.tx_id == b"tx",
    )?;
    let mut cut = query.clone();
    cut.pop();
    decision(
        "xcr-net.decode_krpc a truncated query decoded",
        decode_krpc_peers_and_nodes(&cut).is_none(),
    )?;
    let mut junk = query.clone();
    junk.push(b'x');
    decision(
        "xcr-net.decode_krpc trailing bytes were accepted",
        decode_krpc_peers_and_nodes(&junk).is_none(),
    )?;
    let found = encode_find_node(b"n", &id, &info);
    let found = decode_krpc_peers_and_nodes(&found)
        .ok_or("xcr-net.decode_krpc a find_node query was refused")?;
    decision(
        "xcr-net.decode_krpc a find_node query did not round-trip",
        found.query_method.as_deref() == Some("find_node")
            && found.target_or_info_hash == Some(info),
    )?;
    let announce = encode_announce_peer(b"a", &id, &info, 0, b"tok", false);
    let announce = decode_krpc_peers_and_nodes(&announce)
        .ok_or("xcr-net.decode_krpc an announce_peer query was refused")?;
    decision(
        "xcr-net.decode_krpc port 0 or implied_port 0 was misread",
        announce.announced_port == Some(0) && !announce.implied_port && announce.token.as_deref() == Some(b"tok".as_slice()),
    )?;
    let announce = encode_announce_peer(b"a", &id, &info, u16::MAX, b"tok", true);
    let announce = decode_krpc_peers_and_nodes(&announce)
        .ok_or("xcr-net.decode_krpc an implied-port announce was refused")?;
    decision(
        "xcr-net.decode_krpc the top port or implied_port 1 was misread",
        announce.announced_port == Some(u16::MAX) && announce.implied_port,
    )?;

    let good = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53);
    let peers = [
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1),
        SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 0),
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 80),
        good,
        good,
    ];
    let node = MainlineDhtNode {
        node_id: [0x33; 20],
        addr: good,
    };
    let dead = MainlineDhtNode {
        node_id: [0x34; 20],
        addr: SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 0),
    };
    let response = encode_get_peers_response(b"r", &id, &peers, &[node, dead], b"token");
    let response = decode_krpc_peers_and_nodes(&response)
        .ok_or("xcr-net.decode_krpc a get_peers response was refused")?;
    decision(
        "xcr-net.decode_krpc a peer list kept an unspecified, broadcast, zero-port or duplicate entry",
        response.peers == vec![SocketAddr::V4(good)]
            && response.nodes.len() == 1
            && response.nodes[0] == node
            && response.token.as_deref() == Some(b"token".as_slice()),
    )?;
    let empty = encode_get_peers_response(b"r", &id, &[], &[], b"");
    let empty = decode_krpc_peers_and_nodes(&empty)
        .ok_or("xcr-net.decode_krpc a response with no peers was refused")?;
    decision(
        "xcr-net.decode_krpc an empty peer list was not empty",
        empty.peers.is_empty() && empty.nodes.is_empty() && empty.token.is_none(),
    )?;

    let v6 = SocketAddrV6::new("2001:4860:4860::8888".parse().unwrap(), 1, 0, 0);
    let multi = SocketAddrV6::new("ff02::1".parse().unwrap(), 1, 0, 0);
    let none = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 1, 0, 0);
    let node6 = MainlineDhtNode6 {
        node_id: [0x44; 20],
        addr: v6,
    };
    let dropped = MainlineDhtNode6 {
        node_id: [0x45; 20],
        addr: multi,
    };
    let v6_response = encode_get_peers_response_v6(b"6", &id, &[v6, none], &[node6, dropped], b"t6");
    let v6_response = decode_krpc_peers_and_nodes(&v6_response)
        .ok_or("xcr-net.decode_krpc an IPv6 response was refused")?;
    decision(
        "xcr-net.decode_krpc an IPv6 peer list kept unspecified or multicast nodes",
        v6_response.peers == vec![SocketAddr::V6(v6)] && v6_response.nodes6 == vec![node6],
    )?;

    let mut odd = [0u8; 27];
    odd[..4].copy_from_slice(&[1, 1, 1, 1]);
    let odd_nodes = bstr(&odd);
    let packet = krpc_dict(&[
        (b"r", &{
            let mut inner = bstr(b"id");
            inner.extend(bstr(&id));
            inner.extend(bstr(b"nodes"));
            inner.extend(odd_nodes);
            let mut dict = vec![b'd'];
            dict.extend(inner);
            dict.push(b'e');
            dict
        }),
        (b"t", &bstr(b"z")),
        (b"y", &bstr(b"r")),
    ]);
    let odd_decoded = decode_krpc_peers_and_nodes(&packet)
        .ok_or("xcr-net.decode_krpc a response with a short node list was refused outright")?;
    decision(
        "xcr-net.decode_krpc a node list that is not a multiple of 26 was kept",
        odd_decoded.nodes.is_empty(),
    )?;

    let mut many = Vec::new();
    for i in 0..1_200u16 {
        many.push(SocketAddrV4::new(
            Ipv4Addr::new(8, 8, (i >> 8) as u8, (i & 0xff) as u8),
            9,
        ));
    }
    let huge = encode_get_peers_response(b"h", &id, &many, &[], b"t");
    decision(
        "xcr-net.decode_krpc a packet over 8 KiB was accepted",
        huge.len() > 8_192 && decode_krpc_peers_and_nodes(&huge).is_none(),
    )?;

    let wide_port = krpc_dict(&[
        (b"a", &{
            let mut inner = bstr(b"id");
            inner.extend(bstr(&id));
            inner.extend(bstr(b"port"));
            inner.extend(b"i65536e");
            let mut dict = vec![b'd'];
            dict.extend(inner);
            dict.push(b'e');
            dict
        }),
        (b"q", &bstr(b"announce_peer")),
        (b"t", &bstr(b"p")),
        (b"y", &bstr(b"q")),
    ]);
    let wide = decode_krpc_peers_and_nodes(&wide_port)
        .ok_or("xcr-net.decode_krpc a query with a port above 65535 was refused outright")?;
    decision(
        "xcr-net.decode_krpc a port above 65535 was kept",
        wide.announced_port.is_none() && wide.query_method.as_deref() == Some("announce_peer"),
    )?;
    Ok(())
}

fn rendezvous() -> Result<(), String> {
    let day0 = rendezvous_info_hash("xcr-main", 1, 0);
    decision(
        "xcr-net.rendezvous the same day did not hash the same, or day 0's previous day wrapped",
        rendezvous_info_hash("xcr-main", 1, 0) == day0
            && rendezvous_info_hash("xcr-main", 1, 1) != day0
            && active_rendezvous_info_hashes("xcr-main", 1, 0) == [day0, day0],
    )?;
    let before = SECONDS_PER_UTC_DAY - 1;
    let at = SECONDS_PER_UTC_DAY;
    decision(
        "xcr-net.rendezvous the day did not roll at 86400 seconds",
        active_rendezvous_info_hashes("xcr-main", 1, before)[0] == day0
            && active_rendezvous_info_hashes("xcr-main", 1, at)[0] != day0
            && active_rendezvous_info_hashes("xcr-main", 1, at)[1] == day0,
    )?;
    Ok(())
}

fn lan_and_punch() -> Result<(), String> {
    let frame = LanRendezvousFrame {
        node_address: addr_bytes(7),
        static_x25519: [7; 32],
        p2p_port: 9501,
        nonce: 1,
    };
    let wire = frame.encode("chain", 1);
    decision(
        "xcr-net.lan one beacon did not round-trip",
        wire[..4] == LAN_RENDEZVOUS_MAGIC && LanRendezvousFrame::decode(&wire, "chain", 1) == Some(frame),
    )?;
    decision(
        "xcr-net.lan an empty or truncated beacon decoded",
        LanRendezvousFrame::decode(&[], "chain", 1).is_none()
            && LanRendezvousFrame::decode(&wire[..wire.len() - 1], "chain", 1).is_none(),
    )?;
    let mut bad_magic = wire;
    bad_magic[0] ^= 1;
    decision(
        "xcr-net.lan a bad magic decoded",
        LanRendezvousFrame::decode(&bad_magic, "chain", 1).is_none(),
    )?;
    decision(
        "xcr-net.lan a beacon for another chain decoded",
        LanRendezvousFrame::decode(&frame.encode("chain", 1), "other", 1).is_none(),
    )?;
    let mut flipped = frame.encode("chain", 1);
    flipped[100] ^= 1;
    decision(
        "xcr-net.lan a flipped authenticator decoded",
        LanRendezvousFrame::decode(&flipped, "chain", 1).is_none(),
    )?;
    let zero_port = LanRendezvousFrame {
        p2p_port: 0,
        ..frame
    };
    decision(
        "xcr-net.lan a beacon with port 0 decoded",
        LanRendezvousFrame::decode(&zero_port.encode("chain", 1), "chain", 1).is_none(),
    )?;

    let public = sock("1.1.1.1:80");
    let plan = HolePunchPlan {
        session_nonce: 9,
        target_peer: addr_bytes(3),
        target_static_x25519: [3; 32],
        target_external_addr: public,
        probe_packets: 1,
        retry_spacing_ms: 0,
    };
    decision(
        "xcr-net.hole_punch one plan did not round-trip",
        HolePunchPlan::decode(&plan.encode()) == Some(plan),
    )?;
    decision(
        "xcr-net.hole_punch an empty plan or a bad magic decoded",
        HolePunchPlan::decode(&[]).is_none() && HolePunchPlan::decode(b"XXXX").is_none(),
    )?;
    let mut truncated = plan.encode();
    truncated.pop();
    decision(
        "xcr-net.hole_punch a truncated plan decoded",
        HolePunchPlan::decode(&truncated).is_none(),
    )?;
    for (label, addr, packets) in [
        ("port 0", sock("1.1.1.1:0"), 1u8),
        ("a private address", sock("10.0.0.1:80"), 1),
        ("zero probes", public, 0),
        ("too many probes", public, 9),
    ] {
        let bad = HolePunchPlan {
            target_external_addr: addr,
            probe_packets: packets,
            ..plan
        };
        decision(
            "xcr-net.hole_punch a plan that should be refused decoded",
            HolePunchPlan::decode(&bad.encode()).is_none(),
        )?;
        let _ = label;
    }
    let top = HolePunchPlan {
        probe_packets: HolePunchPlan::MAX_PROBE_PACKETS,
        ..plan
    };
    decision(
        "xcr-net.hole_punch the maximum probe count was refused",
        HolePunchPlan::decode(&top.encode()) == Some(top),
    )?;
    let loopback = sock("127.0.0.1:9");
    let loop_plan = HolePunchPlan {
        target_external_addr: loopback,
        ..plan
    };
    let loop_decoded = HolePunchPlan::decode(&loop_plan.encode());
    if cfg!(test) {
        decision(
            "xcr-net.hole_punch loopback was refused in a test build",
            loop_decoded == Some(loop_plan),
        )?;
    } else {
        decision(
            "xcr-net.hole_punch loopback was accepted outside a test build",
            loop_decoded.is_none(),
        )?;
    }
    let payload = plan.encode_probe_payload(&addr_bytes(4), 0);
    decision(
        "xcr-net.hole_punch a probe payload did not verify",
        HolePunchPlan::verify_probe_payload(&payload, &plan.target_peer, Some(plan.session_nonce))
            == Some((addr_bytes(4), plan.session_nonce, 0)),
    )?;
    decision(
        "xcr-net.hole_punch an empty, truncated or bad-magic probe verified",
        HolePunchPlan::verify_probe_payload(&[], &plan.target_peer, None).is_none()
            && HolePunchPlan::verify_probe_payload(&payload[..10], &plan.target_peer, None).is_none()
            && {
                let mut bad = payload;
                bad[0] ^= 1;
                HolePunchPlan::verify_probe_payload(&bad, &plan.target_peer, None).is_none()
            },
    )?;
    decision(
        "xcr-net.hole_punch a probe for another session or with a flipped tag verified",
        HolePunchPlan::verify_probe_payload(&payload, &plan.target_peer, Some(plan.session_nonce + 1))
            .is_none()
            && {
                let mut bad = payload;
                bad[50] ^= 1;
                HolePunchPlan::verify_probe_payload(&bad, &plan.target_peer, Some(plan.session_nonce))
                    .is_none()
            },
    )?;

    let mut relay = HolePunchRelay::new();
    let a = addr_bytes(1);
    let b = addr_bytes(2);
    decision(
        "xcr-net.hole_punch an unknown pair or a peer with itself was given a plan",
        relay.coordinate_pair(&a, &b).is_none() && relay.coordinate_pair(&a, &a).is_none(),
    )?;
    let ext_a = sock("1.1.1.1:4000");
    let ext_b = sock("8.8.8.8:4000");
    relay.register_peer(
        peer(1, ext_a),
        NatTopology::EndpointIndependentCone {
            local_bind: sock("10.0.0.1:1"),
            external_mapped: ext_a,
        },
    );
    relay.register_peer(
        peer(2, ext_b),
        NatTopology::SymmetricNatRelayRequired {
            latest_observed: ext_b,
        },
    );
    decision(
        "xcr-net.hole_punch a symmetric peer was given a plan",
        relay.coordinate_pair(&a, &b).is_none(),
    )?;
    relay.register_peer(
        peer(2, ext_b),
        NatTopology::PublicDirect(ext_b),
    );
    let (for_a, for_b) = relay
        .coordinate_pair(&a, &b)
        .ok_or("xcr-net.hole_punch two reachable peers were not given a plan")?;
    decision(
        "xcr-net.hole_punch the plans did not name each other or failed to decode",
        for_a.session_nonce == for_b.session_nonce
            && for_a.target_external_addr == ext_b
            && for_b.target_external_addr == ext_a
            && HolePunchPlan::decode(&for_a.encode()) == Some(for_a)
            && HolePunchPlan::decode(&for_b.encode()) == Some(for_b),
    )?;
    relay.register_peer(peer(2, ext_b), NatTopology::Unknown);
    decision(
        "xcr-net.hole_punch an unclassified peer was given a plan",
        relay.coordinate_pair(&a, &b).is_none(),
    )?;
    Ok(())
}

fn packets_and_fragments() -> Result<(), String> {
    let frame = WireFrame {
        channel: ChannelTag::ClientRpcRequest,
        payload: b"ping".to_vec(),
    };
    let packet = QuicPacket {
        connection_id: 7,
        packet_number: 8,
        frame: frame.clone(),
    };
    let bytes = packet.encode();
    decision(
        "xcr-net.quic one packet did not round-trip",
        QuicPacket::decode(&bytes) == Some(packet),
    )?;
    decision(
        "xcr-net.quic an empty packet decoded",
        QuicPacket::decode(&[]).is_none(),
    )?;
    let mut bad_magic = bytes.clone();
    bad_magic[0] ^= 0xff;
    let mut bad_flag = bytes.clone();
    bad_flag[4] = 0;
    decision(
        "xcr-net.quic a bad magic or a retired packet type decoded",
        QuicPacket::decode(&bad_magic).is_none() && QuicPacket::decode(&bad_flag).is_none(),
    )?;
    decision(
        "xcr-net.quic a truncated packet decoded",
        QuicPacket::decode(&bytes[..21]).is_none() && QuicPacket::decode(&bytes[..bytes.len() - 1]).is_none(),
    )?;

    let echo = [1u8; 8];
    let cookie = [2u8; 8];
    let request = encode_cookie_request(echo);
    decision(
        "xcr-net.cookie a cookie request did not round-trip",
        request.len() == MAX_DATAGRAM_BYTES && decode_cookie_request(&request) == Some(echo),
    )?;
    decision(
        "xcr-net.cookie an empty request, a short request or a non-zero pad decoded",
        decode_cookie_request(&[]).is_none()
            && decode_cookie_request(&request[..request.len() - 1]).is_none()
            && {
                let mut padded = request.clone();
                padded[20] = 1;
                decode_cookie_request(&padded).is_none()
            },
    )?;
    let reply = encode_cookie_reply(echo, cookie);
    decision(
        "xcr-net.cookie a cookie reply did not round-trip",
        decode_cookie_reply(&reply) == Some((echo, cookie)),
    )?;
    decision(
        "xcr-net.cookie a short reply or a bad magic decoded",
        decode_cookie_reply(&reply[..reply.len() - 1]).is_none()
            && decode_cookie_reply(&[]).is_none()
            && {
                let mut bad = reply;
                bad[0] ^= 1;
                decode_cookie_reply(&bad).is_none()
            },
    )?;
    // A fixed secret. `StatelessCookieGuard::new` draws two OS secrets and rotates them
    // from the wall clock, so the same address would not hash the same on every run.
    let secret = [0xC0; 32];
    let src = sock("1.1.1.1:9");
    let minted = compute_addr_cookie(&secret, src);
    let mut flipped = minted;
    flipped[0] ^= 1;
    decision(
        "xcr-net.cookie a fresh cookie did not verify, or a flipped cookie or another address did",
        compute_addr_cookie(&secret, src) == minted
            && flipped != minted
            && compute_addr_cookie(&secret, sock("8.8.8.8:9")) != minted
            && compute_addr_cookie(&[0xC1; 32], src) != minted,
    )?;

    let small = vec![7u8; 16];
    let one = fragment_packet(1, FragmentCookies::default(), &small)
        .map_err(|e| format!("xcr-net.fragment a small packet was refused: {e}"))?;
    decision(
        "xcr-net.fragment a packet that fits one datagram was split",
        one == vec![small.clone()],
    )?;
    let exact = vec![3u8; MAX_DATAGRAM_BYTES];
    let exact_out = fragment_packet(1, FragmentCookies::default(), &exact)
        .map_err(|e| format!("xcr-net.fragment: {e}"))?;
    decision(
        "xcr-net.fragment a packet of exactly one datagram was split",
        exact_out == vec![exact],
    )?;
    let over_one = vec![5u8; MAX_DATAGRAM_BYTES + 1];
    let parts = fragment_packet(9, FragmentCookies { echo: [1; 8], ret: [2; 8] }, &over_one)
        .map_err(|e| format!("xcr-net.fragment a two-datagram packet was refused: {e}"))?;
    decision(
        "xcr-net.fragment a packet one byte over the datagram was not split",
        parts.len() >= 2 && FragmentHeader::parse(&parts[0]).is_some(),
    )?;
    decision(
        "xcr-net.fragment an empty datagram or a bad magic parsed as a header",
        FragmentHeader::parse(&[]).is_none()
            && FragmentHeader::parse(&parts[0][..4]).is_none()
            && {
                let mut bad = parts[0].clone();
                bad[0] ^= 1;
                FragmentHeader::parse(&bad).is_none()
            },
    )?;
    let limit = vec![1u8; MAX_FRAGMENTED_PACKET_BYTES];
    decision(
        "xcr-net.fragment a packet at the fragment limit was refused",
        fragment_packet(1, FragmentCookies::default(), &limit).is_ok(),
    )?;
    let past = vec![1u8; MAX_FRAGMENTED_PACKET_BYTES + 1];
    decision(
        "xcr-net.fragment a packet past the fragment limit was accepted",
        fragment_packet(1, FragmentCookies::default(), &past).is_err(),
    )?;

    let v4 = sock("1.1.1.1:9");
    let mapped = SocketAddr::V6(SocketAddrV6::new(Ipv4Addr::new(1, 1, 1, 1).to_ipv6_mapped(), 9, 0, 0));
    let v6 = sock("[2001:4860:4860::8888]:9");
    decision(
        "xcr-net.wire_peer_addr an IPv4 peer on an IPv6 socket was not mapped, or a mapped address was not unwrapped",
        wire_peer_addr(true, v4) == mapped
            && wire_peer_addr(false, v4) == v4
            && wire_peer_addr(true, v6) == v6
            && canonical_peer_addr(mapped) == v4
            && canonical_peer_addr(v4) == v4
            && canonical_peer_addr(v6) == v6,
    )?;
    Ok(())
}

fn locators() -> Result<(), String> {
    let kinds = [
        TransportLocator::UdpIpv4 {
            ip: [1, 1, 1, 1],
            port: 9,
        },
        TransportLocator::UdpIpv6 {
            ip: [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            port: 9,
        },
        TransportLocator::OverlayPubkeyRoute([9; 32]),
        TransportLocator::SubGhzLoRa {
            freq_khz: 915_000,
            slot: 1,
        },
        TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 6]),
        TransportLocator::DelayTolerantBundle {
            endpoint_id: "dtn://probe".into(),
            one_way_light_secs: 1,
        },
    ];
    for kind in &kinds {
        let mut bytes = Vec::new();
        decision(
            "xcr-net.locator a locator did not encode",
            kind.encode_into(&mut bytes),
        )?;
        let mut pos = 0;
        decision(
            "xcr-net.locator one locator did not round-trip",
            TransportLocator::decode_from(&bytes, &mut pos) == Some(kind.clone()) && pos == bytes.len(),
        )?;
    }
    decision(
        "xcr-net.locator an empty buffer or an unknown tag decoded",
        TransportLocator::decode_from(&[], &mut 0).is_none()
            && TransportLocator::decode_from(&[0], &mut 0).is_none()
            && TransportLocator::decode_from(&[1], &mut 0).is_none(),
    )?;
    let empty_dtn = TransportLocator::DelayTolerantBundle {
        endpoint_id: String::new(),
        one_way_light_secs: 0,
    };
    let long_dtn = TransportLocator::DelayTolerantBundle {
        endpoint_id: "d".repeat(129),
        one_way_light_secs: 0,
    };
    decision(
        "xcr-net.locator an empty or over-long delay-tolerant name encoded",
        !empty_dtn.encode_into(&mut Vec::new()) && !long_dtn.encode_into(&mut Vec::new()),
    )?;
    let at_limit = TransportLocator::DelayTolerantBundle {
        endpoint_id: "d".repeat(128),
        one_way_light_secs: 0,
    };
    let mut bytes = Vec::new();
    decision(
        "xcr-net.locator a 128-byte delay-tolerant name was refused",
        at_limit.encode_into(&mut bytes)
            && TransportLocator::decode_from(&bytes, &mut 0) == Some(at_limit),
    )?;

    let record = MultiTransportPeerRecord {
        node_address: addr_bytes(1),
        locators: kinds.into_iter().collect(),
    };
    let wire = record
        .to_bytes()
        .ok_or("xcr-net.peer_record one record did not encode")?;
    decision(
        "xcr-net.peer_record one record did not round-trip",
        MultiTransportPeerRecord::from_bytes(&wire) == Some(record.clone()),
    )?;
    decision(
        "xcr-net.peer_record an empty buffer, a trailing byte or a zero count decoded",
        MultiTransportPeerRecord::from_bytes(&[]).is_none()
            && MultiTransportPeerRecord::from_bytes(&{
                let mut extra = wire.clone();
                extra.push(0);
                extra
            })
            .is_none()
            && MultiTransportPeerRecord::from_bytes(&[0; 33]).is_none(),
    )?;
    decision(
        "xcr-net.peer_record an empty locator list encoded",
        MultiTransportPeerRecord {
            node_address: addr_bytes(1),
            locators: Vec::new(),
        }
        .to_bytes()
        .is_none(),
    )?;
    let eight = MultiTransportPeerRecord {
        node_address: addr_bytes(1),
        locators: (0..8)
            .map(|i| TransportLocator::UdpIpv4 {
                ip: [1, 1, 1, i],
                port: 1,
            })
            .collect(),
    };
    let nine = MultiTransportPeerRecord {
        locators: (0..9)
            .map(|i| TransportLocator::UdpIpv4 {
                ip: [1, 1, 1, i],
                port: 1,
            })
            .collect(),
        ..eight.clone()
    };
    decision(
        "xcr-net.peer_record eight locators were refused or nine were accepted",
        eight.to_bytes().is_some() && nine.to_bytes().is_none(),
    )?;

    let ok_bridge = LocalityBridgeCommit {
        source_zone_id: 1,
        target_zone_id: 2,
        source_epoch: EpochId(1),
        burned_on_source: Amount::from_bits(1),
        claimable_on_target: Amount::from_bits(1),
        stark_state_root: Hash32([2; 32]),
    };
    decision(
        "xcr-net.bridge a conserving bridge was refused",
        ok_bridge.is_conservation_valid(),
    )?;
    for bad in [
        LocalityBridgeCommit {
            target_zone_id: 1,
            ..ok_bridge
        },
        LocalityBridgeCommit {
            burned_on_source: Amount::ZERO,
            claimable_on_target: Amount::ZERO,
            ..ok_bridge
        },
        LocalityBridgeCommit {
            claimable_on_target: Amount::from_bits(2),
            ..ok_bridge
        },
        LocalityBridgeCommit {
            stark_state_root: Hash32::ZERO,
            ..ok_bridge
        },
    ] {
        decision(
            "xcr-net.bridge a bridge that does not conserve was accepted",
            !bad.is_conservation_valid(),
        )?;
    }
    decision(
        "xcr-net.bridge two different bridges shared a nullifier",
        ok_bridge.bridge_nullifier() != LocalityBridgeCommit {
            source_epoch: EpochId(2),
            ..ok_bridge
        }
        .bridge_nullifier(),
    )?;

    let mut grace = PartitionModeController::new(0);
    decision(
        "xcr-net.partition a grace of 0 did not become 3, or 6667 bps left fast quorum",
        grace.partition_grace_epochs == 3
            && grace.observe_reachable_quorum_bps(6_667) == SettlementConnectivityMode::GlobalFastQuorum,
    )?;
    decision(
        "xcr-net.partition one or two epochs under 6667 bps switched immediately",
        grace.observe_reachable_quorum_bps(6_666) == SettlementConnectivityMode::GlobalFastQuorum
            && grace.observe_reachable_quorum_bps(6_666) == SettlementConnectivityMode::GlobalFastQuorum,
    )?;
    decision(
        "xcr-net.partition the third degraded epoch did not switch, or a recovery did not switch back",
        grace.observe_reachable_quorum_bps(6_666) == SettlementConnectivityMode::PartitionOfflineAllowance
            && grace.observe_reachable_quorum_bps(6_667) == SettlementConnectivityMode::GlobalFastQuorum
            && grace.degraded_epochs == 0,
    )?;
    let mut immediate = PartitionModeController::new(1);
    decision(
        "xcr-net.partition a grace of one epoch did not switch on the first degraded reading",
        immediate.observe_reachable_quorum_bps(6_666)
            == SettlementConnectivityMode::PartitionOfflineAllowance,
    )?;
    Ok(())
}

fn peer_book() -> Result<(), String> {
    let mut book = PeerBook::open(None, &[]);
    decision(
        "xcr-net.peer_book an empty book offered a peer",
        book.known().is_empty()
            && book.needs_introductions()
            && book.current(&[1; 32]).is_none()
            && book.second_opinion(sock("1.1.1.1:1"), &[1; 32]).is_none(),
    )?;
    let builtin = sock("1.1.1.1:9501");
    let mut book = PeerBook::open(None, &[builtin]);
    decision(
        "xcr-net.peer_book a book of only built-in peers did not still want introductions",
        book.needs_introductions() && book.current(&[1; 32]) == Some(builtin),
    )?;
    let learned = book.introduce(|who| {
        (who == builtin).then(|| {
            vec![
                sock("1.1.1.2:1"),
                sock("1.1.1.3:1"),
                sock("1.1.1.4:1"),
                sock("10.0.0.1:1"),
            ]
        })
    });
    decision(
        "xcr-net.peer_book a public introducer kept a third peer from one range or a private peer",
        learned == 2
            && book.known().iter().any(|(a, _)| *a == sock("1.1.1.2:1"))
            && !book.known().iter().any(|(a, _)| *a == sock("1.1.1.4:1"))
            && !book.known().iter().any(|(a, _)| *a == sock("10.0.0.1:1")),
    )?;
    let local = sock("127.0.0.1:1");
    let mut local_book = PeerBook::open(None, &[local]);
    let n = local_book.introduce(|_| Some(vec![sock("10.1.2.3:9")]));
    decision(
        "xcr-net.peer_book a local introducer refused a private peer",
        n == 1,
    )?;

    let mut sizes = PeerBook::open(None, &[]);
    for i in 0..5u16 {
        sizes.add_nearby(v4([10, 9, 0, i as u8], 1));
    }
    decision(
        "xcr-net.peer_book five peers were treated as enough",
        sizes.needs_introductions(),
    )?;
    sizes.add_nearby(sock("10.9.0.5:1"));
    decision(
        "xcr-net.peer_book six peers still wanted introductions",
        !sizes.needs_introductions(),
    )?;
    let mut full = PeerBook::open(None, &[]);
    for i in 0..64u16 {
        full.add_nearby(v4([10, (i >> 8) as u8, i as u8, 1], 1));
    }
    let before = full.known().len();
    full.add_nearby(sock("10.2.0.1:1"));
    decision(
        "xcr-net.peer_book the 65th nearby peer was kept",
        full.known().len() == before && before == 64,
    )?;
    full.add_by_hand(sock("10.2.0.2:1"));
    decision(
        "xcr-net.peer_book a hand-added peer was refused on a full list",
        full.known().len() == before + 1,
    )?;

    let mut drops = PeerBook::open(None, &[builtin]);
    let offered = sock("8.8.8.8:1");
    drops.introduce(|_| Some(vec![offered]));
    drops.failed(offered);
    drops.failed(offered);
    decision(
        "xcr-net.peer_book a peer was forgotten before three failures",
        drops.known().iter().any(|(a, _)| *a == offered),
    )?;
    drops.failed(offered);
    decision(
        "xcr-net.peer_book an introduced peer was kept after three failures",
        !drops.known().iter().any(|(a, _)| *a == offered),
    )?;
    let hand = sock("9.9.9.9:1");
    let mut hands = PeerBook::open(None, &[builtin]);
    hands.add_by_hand(hand);
    decision(
        "xcr-net.peer_book a hand-added peer was not preferred to a built-in one",
        hands.current(&[3; 32]) == Some(hand),
    )?;
    for _ in 0..3 {
        hands.failed(hand);
    }
    decision(
        "xcr-net.peer_book a hand-added peer was deleted, or still used, after three failures",
        hands.current(&[3; 32]) == Some(builtin)
            && hands.known().iter().any(|(a, s)| *a == hand && *s == PeerSource::AddedByHand),
    )?;
    let mut opinions = PeerBook::open(None, &[]);
    let left = sock("9.9.9.9:1");
    let right = sock("8.8.4.4:1");
    opinions.add_by_hand(left);
    opinions.add_by_hand(right);
    decision(
        "xcr-net.peer_book a second opinion was the same peer",
        opinions.second_opinion(left, &[4; 32]) == Some(right)
            && opinions.second_opinion(right, &[4; 32]) == Some(left),
    )?;
    let mut only = PeerBook::open(None, &[]);
    only.add_by_hand(left);
    decision(
        "xcr-net.peer_book the only peer was offered as its own second opinion",
        only.second_opinion(left, &[4; 32]).is_none(),
    )?;

    let dir = std::env::temp_dir();
    let path = dir.join(format!("xcr-net-release-probe-{}.txt", std::process::id()));
    let empty_path = dir.join(format!("xcr-net-release-probe-empty-{}.txt", std::process::id()));
    let write = (|| {
        std::fs::write(
            &path,
            "9.9.9.9:9501 hand\nnot-a-socket nearby\n8.8.4.4:1 via=1.1.1.1:1\n1.0.0.1:9\n",
        )?;
        std::fs::write(&empty_path, "")?;
        Ok::<(), std::io::Error>(())
    })();
    let result = match write {
        Err(e) => Err(format!("xcr-net.peer_book the list file could not be written: {e}")),
        Ok(()) => peer_book_files(&path, &empty_path),
    };
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&empty_path);
    result
}

fn peer_book_files(path: &std::path::Path, empty_path: &std::path::Path) -> Result<(), String> {
    let book = PeerBook::open(Some(path.to_path_buf()), &[sock("127.0.0.1:1")]);
    let known = book.known();
    decision(
        "xcr-net.peer_book one saved peer was dropped or a garbage line was kept",
        known.iter().any(|(a, s)| *a == sock("9.9.9.9:9501") && *s == PeerSource::AddedByHand)
            && known.iter().any(|(a, s)| {
                *a == sock("8.8.4.4:1") && *s == PeerSource::IntroducedBy(sock("1.1.1.1:1"))
            })
            && known
                .iter()
                .any(|(a, s)| *a == sock("1.0.0.1:9") && *s == PeerSource::Nearby)
            && !known.iter().any(|(a, _)| a.to_string().contains("not-a-socket")),
    )?;
    let empty = PeerBook::open(Some(empty_path.to_path_buf()), &[sock("127.0.0.1:1")]);
    decision(
        "xcr-net.peer_book an empty list file invented a peer",
        empty.known().len() == 1 && empty.known()[0].1 == PeerSource::BuiltIn,
    )?;
    Ok(())
}

fn handshakes() -> Result<(), String> {
    let network = handshake_network_id("xcr-release-probe", 1);
    let alice = PeerIdentity::from_seed([0xa1; 32]);
    let bob = PeerIdentity::from_seed([0xb0; 32]);
    let alice_addr = sock("10.0.0.1:9000");
    let t0 = Instant::now();
    let mut inbound = InboundHandshakes::new(network);
    let other = handshake_network_id("xcr-release-probe", 2);
    let (_, foreign) = InitiatorHandshake::start(&alice, &other, &[1; 32]);
    decision(
        "xcr-net.handshake a flight from another network was answered",
        inbound
            .on_init(&bob, alice_addr, &foreign, &[2; 32], t0)
            .is_none()
            && inbound.is_empty(),
    )?;

    let (mut stray_state, stray_init) = InitiatorHandshake::start(&alice, &network, &[3; 32]);
    let mut stray_table = InboundHandshakes::new(network);
    let stray_resp = stray_table
        .on_init(&bob, alice_addr, &stray_init, &[4; 32], t0)
        .ok_or("xcr-net.handshake a same-network flight 1 was refused")?;
    let stray_auth = stray_state
        .answer(&alice, &stray_resp)
        .ok_or("xcr-net.handshake flight 2 was refused")?;
    decision(
        "xcr-net.handshake an auth with no flight 1 was accepted",
        inbound.on_auth(&bob, alice_addr, &stray_auth, t0).is_none() && inbound.is_empty(),
    )?;

    let mut inbound = InboundHandshakes::new(network);
    let (mut alice_state, init) = InitiatorHandshake::start(&alice, &network, &[7; 32]);
    let resp = inbound
        .on_init(&bob, alice_addr, &init, &[8; 32], t0)
        .ok_or("xcr-net.handshake a same-network flight 1 was refused")?;
    let again = inbound
        .on_init(&bob, alice_addr, &init, &[9; 32], t0)
        .ok_or("xcr-net.handshake the same flight 1 was refused the second time")?;
    decision(
        "xcr-net.handshake the same flight 1 was answered differently",
        again == resp && inbound.len() == 1,
    )?;
    let flight3 = alice_state
        .answer(&alice, &resp)
        .ok_or("xcr-net.handshake flight 2 was refused")?;
    let mut changed = flight3.clone();
    changed.static_pub[0] ^= 1;
    decision(
        "xcr-net.handshake a flight 3 for another handshake was accepted or dropped the real one",
        inbound.on_auth(&bob, alice_addr, &changed, t0).is_none()
            && inbound.contains(&alice_addr, t0),
    )?;
    let (mut bob_cipher, flight4, peer) = inbound
        .on_auth(&bob, alice_addr, &flight3, t0)
        .ok_or("xcr-net.handshake a valid flight 3 was refused")?;
    decision(
        "xcr-net.handshake the proven peer was someone else, or the handshake was kept",
        peer.address() == alice.address() && !inbound.contains(&alice_addr, t0),
    )?;
    decision(
        "xcr-net.handshake the same flight 3 was accepted twice",
        inbound.on_auth(&bob, alice_addr, &flight3, t0).is_none(),
    )?;
    let (mut alice_cipher, seen) = alice_state
        .finish(&alice, &flight4)
        .map_err(|_| "xcr-net.handshake flight 4 was refused".to_owned())?;
    decision(
        "xcr-net.handshake flight 4 named someone other than the responder",
        seen.address() == bob.address(),
    )?;
    let sealed = alice_cipher.seal(b"ping");
    decision(
        "xcr-net.handshake a short ciphertext was accepted",
        bob_cipher.open(&[]).is_none() && bob_cipher.open(&[0; 8]).is_none(),
    )?;
    decision(
        "xcr-net.handshake a sealed payload did not open",
        bob_cipher.open(&sealed).as_deref() == Some(b"ping".as_slice()),
    )?;
    decision(
        "xcr-net.handshake a replayed payload was accepted",
        bob_cipher.open(&sealed).is_none(),
    )?;
    let mut flipped = alice_cipher.seal(b"ping");
    if flipped.len() > 8 {
        flipped[8] ^= 1;
    }
    decision(
        "xcr-net.handshake a flipped ciphertext was accepted",
        bob_cipher.open(&flipped).is_none(),
    )?;

    let mut limited = InboundHandshakes::new(network);
    let (_, init) = InitiatorHandshake::start(&alice, &network, &[10; 32]);
    for port in 0..20u16 {
        let at = t0 + Duration::from_millis(u64::from(port));
        if limited
            .on_init(&bob, v4([10, 1, 0, 1], 100 + port), &init, &[port as u8; 32], at)
            .is_none()
        {
            return Err("xcr-net.handshake a flight under the per-address cap was refused".to_owned());
        }
        if limited.len() > MAX_INBOUND_HANDSHAKES_PER_IP {
            return Err("xcr-net.handshake more than 8 handshakes were kept for one address".to_owned());
        }
    }
    let now = t0 + Duration::from_millis(20);
    decision(
        "xcr-net.handshake the per-address cap did not keep the newest 8",
        limited.len() == MAX_INBOUND_HANDSHAKES_PER_IP
            && !limited.contains(&v4([10, 1, 0, 1], 100), now)
            && limited.contains(&v4([10, 1, 0, 1], 119), now),
    )?;

    let mut table = InboundHandshakes::new(network);
    let kept = v4([10, 2, 0, 1], 1);
    table
        .on_init(&bob, kept, &init, &[1; 32], t0)
        .ok_or("xcr-net.handshake a flight was refused")?;
    decision(
        "xcr-net.handshake a handshake expired early or lived past its time",
        table.contains(&kept, t0 + INBOUND_HANDSHAKE_TTL - Duration::from_nanos(1))
            && !table.contains(&kept, t0 + INBOUND_HANDSHAKE_TTL),
    )?;
    table.expire(t0 + INBOUND_HANDSHAKE_TTL);
    decision(
        "xcr-net.handshake expire left a handshake that was past its time",
        table.is_empty(),
    )?;

    let mut full = InboundHandshakes::new(network);
    for i in 0..MAX_INBOUND_HANDSHAKES as u32 {
        let ip = Ipv4Addr::from(0x0b00_0000 + i);
        let at = t0 + Duration::from_millis(u64::from(i));
        if full
            .on_init(&bob, SocketAddr::new(IpAddr::V4(ip), 1), &init, &[(i & 0xff) as u8; 32], at)
            .is_none()
        {
            return Err("xcr-net.handshake a flight under the table cap was refused".to_owned());
        }
    }
    let oldest = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(0x0b00_0000)), 1);
    let extra = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(0x0c00_0001)), 1);
    let at = t0 + Duration::from_millis(MAX_INBOUND_HANDSHAKES as u64);
    full.on_init(&bob, extra, &init, &[0xab; 32], at)
        .ok_or("xcr-net.handshake a flight that should evict the oldest was refused")?;
    decision(
        "xcr-net.handshake a full table did not evict the oldest handshake",
        full.len() == MAX_INBOUND_HANDSHAKES
            && !full.contains(&oldest, at)
            && full.contains(&extra, at),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
