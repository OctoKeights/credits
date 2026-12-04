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

use super::*;

#[test]
fn deterministic_daily_rendezvous_info_hash_rotates_and_isolates_chains() {
    let day_100 = rendezvous_info_hash("credits-mainnet", 1, 100);
    let day_100_again = rendezvous_info_hash("credits-mainnet", 1, 100);
    let day_101 = rendezvous_info_hash("credits-mainnet", 1, 101);
    let other_run = rendezvous_info_hash("credits-mainnet", 2, 100);
    let other_chain = rendezvous_info_hash("credits-testnet", 1, 100);

    assert_eq!(day_100, day_100_again);
    assert_ne!(day_100, day_101);
    assert_ne!(day_100, other_run);
    assert_ne!(day_100, other_chain);

    let pair = active_rendezvous_info_hashes("credits-mainnet", 1, 101 * SECONDS_PER_UTC_DAY + 5);
    assert_eq!(pair, [day_101, day_100]);
}

#[test]
fn bep5_krpc_bencode_roundtrips_compact_peer_extraction_and_mock_router_walk() {
    let tx_id = b"x1";
    let local_id = [0x42u8; 20];
    let info_hash = rendezvous_info_hash("credits-mainnet", 1, 20_500);

    // 1. Query round-trips (`get_peers`, `find_node`, `announce_peer`):
    let gp = encode_get_peers(tx_id, &local_id, &info_hash);
    let gp_dec = decode_krpc_peers_and_nodes(&gp).expect("decode get_peers");
    assert_eq!(gp_dec.tx_id, tx_id);
    assert_eq!(gp_dec.query_method.as_deref(), Some("get_peers"));
    assert_eq!(gp_dec.responder_id, Some(local_id));
    assert_eq!(gp_dec.target_or_info_hash, Some(info_hash));

    let fn_pkt = encode_find_node(b"f9", &local_id, &[0x99; 20]);
    let fn_dec = decode_krpc_peers_and_nodes(&fn_pkt).expect("decode find_node");
    assert_eq!(fn_dec.query_method.as_deref(), Some("find_node"));
    assert_eq!(fn_dec.target_or_info_hash, Some([0x99; 20]));

    let ann = encode_announce_peer(b"a7", &local_id, &info_hash, 9501, b"tok-xyz", true);
    let ann_dec = decode_krpc_peers_and_nodes(&ann).expect("decode announce_peer");
    assert_eq!(ann_dec.query_method.as_deref(), Some("announce_peer"));
    assert_eq!(ann_dec.announced_port, Some(9501));
    assert!(ann_dec.implied_port);
    assert_eq!(ann_dec.token.as_deref(), Some(&b"tok-xyz"[..]));

    // 2. Response round-trip with compact 6-byte `values` and 26-byte `nodes`:
    let peer1: SocketAddrV4 = "203.0.113.15:9501".parse().unwrap();
    let peer2: SocketAddrV4 = "198.51.100.88:9502".parse().unwrap();
    let node1 = MainlineDhtNode {
        node_id: [0x11; 20],
        addr: "192.0.2.44:6881".parse().unwrap(),
    };
    let resp_bytes =
        encode_get_peers_response(tx_id, &[0x77; 20], &[peer1, peer2], &[node1], b"write-tok");
    let resp_dec = decode_krpc_peers_and_nodes(&resp_bytes).expect("decode KRPC response");
    assert_eq!(resp_dec.tx_id, tx_id);
    assert_eq!(resp_dec.responder_id, Some([0x77; 20]));
    assert_eq!(
        resp_dec.peers,
        vec![SocketAddr::V4(peer1), SocketAddr::V4(peer2)]
    );
    assert_eq!(resp_dec.nodes, vec![node1]);
    assert_eq!(resp_dec.token.as_deref(), Some(&b"write-tok"[..]));

    // Malformed / deeply nested bencode is safely rejected without panic:
    assert!(decode_krpc_peers_and_nodes(b"").is_none());
    assert!(decode_krpc_peers_and_nodes(b"d1:ti-0ee").is_none());
    assert!(decode_krpc_peers_and_nodes(b"d1:t02:abe").is_none());
    let deep_lists = vec![b'l'; 40];
    assert!(decode_krpc_peers_and_nodes(&deep_lists).is_none());

    // 3. Offline loopback 2-hop BEP-5 DHT walk (`router -> closer node -> target Credits peer`):
    let router_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let closer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let router_addr = router_sock.local_addr().unwrap();
    let SocketAddr::V4(closer_v4) = closer_sock.local_addr().unwrap() else {
        unreachable!()
    };
    let advertised_xcr_peer: SocketAddrV4 = "203.0.113.200:9501".parse().unwrap();

    let server_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 1_500];
        // Hop 1: `router_sock` receives `get_peers` and returns `closer_v4` in `nodes`:
        let (n1, src1) = router_sock.recv_from(&mut buf).unwrap();
        let q1 = decode_krpc_peers_and_nodes(&buf[..n1]).unwrap();
        let reply1 = encode_get_peers_response(
            &q1.tx_id,
            &[0x10; 20],
            &[],
            &[MainlineDhtNode {
                node_id: info_hash,
                addr: closer_v4,
            }],
            b"",
        );
        router_sock.send_to(&reply1, src1).unwrap();

        // Hop 2: `closer_sock` receives `get_peers` and returns `advertised_xcr_peer` + `token`:
        let (n2, src2) = closer_sock.recv_from(&mut buf).unwrap();
        let q2 = decode_krpc_peers_and_nodes(&buf[..n2]).unwrap();
        let reply2 =
            encode_get_peers_response(&q2.tx_id, &info_hash, &[advertised_xcr_peer], &[], b"tok42");
        closer_sock.send_to(&reply2, src2).unwrap();

        // Also verify client automatically sent `announce_peer` with `tok42`:
        closer_sock
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let (n3, _) = closer_sock.recv_from(&mut buf).unwrap();
        let q3 = decode_krpc_peers_and_nodes(&buf[..n3]).unwrap();
        assert_eq!(q3.query_method.as_deref(), Some("announce_peer"));
        assert_eq!(q3.announced_port, Some(9505));
        assert_eq!(q3.token.as_deref(), Some(&b"tok42"[..]));
    });

    let found = query_mainline_dht_endpoints(
        &[router_addr],
        &local_id,
        &info_hash,
        Some(9505),
        Duration::from_millis(500),
    )
    .unwrap();
    assert_eq!(found, vec![SocketAddr::V4(advertised_xcr_peer)]);
    server_thread.join().unwrap();
}

#[test]
fn lan_rendezvous_beacon_discovers_peers_and_isolates_chain_id_and_self_echoes() {
    let addr_laptop_a = Address::from_bytes([0xa1; 32]);
    let addr_laptop_b = Address::from_bytes([0xb2; 32]);
    let addr_foreign = Address::from_bytes([0xc3; 32]);

    let mut laptop_b = LanRendezvousBeacon::bind_custom(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:9".parse().unwrap(),
        "credits-lan",
        7,
        addr_laptop_b,
        [0x22; 32],
        9502,
    )
    .unwrap();
    let target = laptop_b.local_beacon_addr().unwrap();
    laptop_b.set_target_addr(target);

    let laptop_a = LanRendezvousBeacon::bind_custom(
        "127.0.0.1:0".parse().unwrap(),
        target,
        "credits-lan",
        7,
        addr_laptop_a,
        [0x11; 32],
        9501,
    )
    .unwrap();
    let wrong_chain = LanRendezvousBeacon::bind_custom(
        "127.0.0.1:0".parse().unwrap(),
        target,
        "other-chain",
        7,
        addr_foreign,
        [0x33; 32],
        9503,
    )
    .unwrap();
    let wrong_run = LanRendezvousBeacon::bind_custom(
        "127.0.0.1:0".parse().unwrap(),
        target,
        "credits-lan",
        8,
        addr_foreign,
        [0x33; 32],
        9504,
    )
    .unwrap();

    // Send self-echo (`laptop_b`), wrong chain, wrong run, and genuine `laptop_a` beacon:
    laptop_b.send_beacon().unwrap();
    wrong_chain.send_beacon().unwrap();
    wrong_run.send_beacon().unwrap();
    laptop_a.send_beacon().unwrap();

    let deadline = Instant::now() + Duration::from_millis(250);
    let mut peers = Vec::new();
    while Instant::now() < deadline && peers.is_empty() {
        peers = laptop_b.poll_discovered_peers();
        if peers.is_empty() {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].address, addr_laptop_a);
    assert_eq!(peers[0].static_x25519, [0x11; 32]);
    assert_eq!(
        peers[0].socket_addr,
        SocketAddr::from(([127, 0, 0, 1], 9501))
    );
}

#[test]
fn two_packet_udp_hole_punch_coordinator_connects_cone_nat_peers_and_refuses_symmetric() {
    let timeout = Duration::from_millis(250);
    let mut ep_home_a = UdpQuicEndpoint::bind_loopback(0x1111, timeout).unwrap();
    let mut ep_home_b = UdpQuicEndpoint::bind_loopback(0x2222, timeout).unwrap();

    let peer_a = PeerDescriptor {
        address: Address::from_bytes([0x0a; 32]),
        static_x25519: [0xaa; 32],
        socket_addr: "192.168.1.10:9400".parse().unwrap(),
    };
    let peer_b = PeerDescriptor {
        address: Address::from_bytes([0x0b; 32]),
        static_x25519: [0xbb; 32],
        socket_addr: "10.0.0.20:9400".parse().unwrap(),
    };
    let peer_sym = PeerDescriptor {
        address: Address::from_bytes([0x0c; 32]),
        static_x25519: [0xcc; 32],
        socket_addr: "10.0.0.30:9400".parse().unwrap(),
    };

    // Classify home routers via `NatDetector` STUN-style observations from two public peers:
    let r1: SocketAddr = "198.51.100.1:9501".parse().unwrap();
    let r2: SocketAddr = "198.51.100.2:9501".parse().unwrap();

    let mut det_a = NatDetector::new(peer_a.socket_addr);
    det_a.record_observation(r1, ep_home_a.local_addr());
    det_a.record_observation(r2, ep_home_a.local_addr());

    let mut det_b = NatDetector::new(peer_b.socket_addr);
    det_b.record_observation(r1, ep_home_b.local_addr());
    det_b.record_observation(r2, ep_home_b.local_addr());

    let mut det_sym = NatDetector::new(peer_sym.socket_addr);
    det_sym.record_observation(r1, "203.0.113.55:40001".parse().unwrap());
    det_sym.record_observation(r2, "203.0.113.55:40999".parse().unwrap());

    let mut relay = HolePunchRelay::new();
    relay.register_from_detector(peer_a, &det_a);
    relay.register_from_detector(peer_b, &det_b);
    relay.register_from_detector(peer_sym, &det_sym);

    // Symmetric NAT cannot be direct-punched -> coordinator returns `None` so EdgeRelay is used:
    assert!(
        relay
            .coordinate_pair(&peer_a.address, &peer_sym.address)
            .is_none()
    );

    // Two Endpoint-Independent Cone NAT peers get matching 2-packet punch plans:
    let (plan_a, plan_b) = relay
        .coordinate_pair(&peer_a.address, &peer_b.address)
        .expect("coordinate cone NAT pair");
    assert_eq!(plan_a.session_nonce, plan_b.session_nonce);
    assert_eq!(plan_a.probe_packets, 2);
    assert_eq!(plan_a.target_external_addr, ep_home_b.local_addr());
    assert_eq!(plan_b.target_external_addr, ep_home_a.local_addr());

    // Wire round-trip of `HolePunchPlan`:
    let decoded_a = HolePunchPlan::decode(&plan_a.encode()).unwrap();
    assert_eq!(decoded_a, plan_a);

    // Both peers execute their 2-packet UDP punch simultaneously and authenticate each other's probes!
    assert_eq!(
        decoded_a
            .execute_punch(&mut ep_home_a, &peer_a.address)
            .unwrap(),
        2
    );
    assert_eq!(
        plan_b
            .execute_punch(&mut ep_home_b, &peer_b.address)
            .unwrap(),
        2
    );

    for expected_seq in 0..2u8 {
        let (src_on_b, pkt_on_b) = ep_home_b.recv_packet().unwrap();
        assert_eq!(src_on_b, ep_home_a.local_addr());
        let (sender_a, nonce_a, seq_a) = HolePunchPlan::verify_probe_payload(
            &pkt_on_b.frame.payload,
            &peer_b.address,
            Some(plan_b.session_nonce),
        )
        .expect("authentic hole-punch probe from A");
        assert_eq!(sender_a, peer_a.address);
        assert_eq!(nonce_a, plan_b.session_nonce);
        assert_eq!(seq_a, expected_seq);
    }
}

#[test]
fn hole_punch_bounds_target_validation_relay_cap_and_krpc_tx_id_verification() {
    // 1. `HolePunchPlan` enforces `1 <= probe_packets <= 8` and public IP targets.
    let base_plan = HolePunchPlan {
        session_nonce: 0x1234_5678,
        target_peer: Address::from_bytes([0x44; 32]),
        target_static_x25519: [0x55; 32],
        target_external_addr: "8.8.8.8:9501".parse().unwrap(),
        probe_packets: 8,
        retry_spacing_ms: 25,
    };
    assert_eq!(HolePunchPlan::decode(&base_plan.encode()), Some(base_plan));

    let mut too_many_probes = base_plan;
    too_many_probes.probe_packets = 9;
    assert!(HolePunchPlan::decode(&too_many_probes.encode()).is_none());

    let mut zero_probes = base_plan;
    zero_probes.probe_packets = 0;
    assert!(HolePunchPlan::decode(&zero_probes.encode()).is_none());

    // `execute_punch` also clamps in-memory `probe_packets` at `<= 8` and rejects non-public targets:
    let mut ep = UdpQuicEndpoint::bind_loopback(0x7001, Duration::from_millis(50)).unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut burst_plan = base_plan;
    burst_plan.target_external_addr = sink.local_addr().unwrap();
    burst_plan.probe_packets = 200;
    assert_eq!(
        burst_plan
            .execute_punch(&mut ep, &Address::from_bytes([0x11; 32]))
            .unwrap(),
        8
    );

    for bad_target in [
        "10.0.0.1:9501",
        "192.168.1.5:9501",
        "100.64.0.1:9501",
        "203.0.113.5:9501",
        "224.0.0.1:9501",
        "[2001:db8::1]:9501",
        "[::ffff:10.0.0.1]:9501",
        "8.8.8.8:0",
    ] {
        let mut bad_plan = base_plan;
        bad_plan.target_external_addr = bad_target.parse().unwrap();
        assert!(
            HolePunchPlan::decode(&bad_plan.encode()).is_none(),
            "must reject {bad_target}"
        );
        assert!(
            bad_plan
                .execute_punch(&mut ep, &Address::from_bytes([0x11; 32]))
                .is_err(),
            "execute_punch must reject {bad_target}"
        );
    }

    // 2. `HolePunchRelay` caps `peers <= 4_096` and refuses non-public external mappings.
    let mut relay = HolePunchRelay::new();
    let bad_peer_a = PeerDescriptor {
        address: Address::from_bytes([0xf1; 32]),
        static_x25519: [1; 32],
        socket_addr: "192.168.1.2:9400".parse().unwrap(),
    };
    let bad_peer_b = PeerDescriptor {
        address: Address::from_bytes([0xf2; 32]),
        static_x25519: [2; 32],
        socket_addr: "192.168.1.3:9400".parse().unwrap(),
    };
    relay.register_peer(
        bad_peer_a,
        NatTopology::PublicDirect("100.64.0.10:9501".parse().unwrap()),
    );
    relay.register_peer(
        bad_peer_b,
        NatTopology::PublicDirect("8.8.8.8:9501".parse().unwrap()),
    );
    assert!(
        relay
            .coordinate_pair(&bad_peer_a.address, &bad_peer_b.address)
            .is_none()
    );

    for i in 0..(HolePunchRelay::MAX_PEERS + 128) {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let desc = PeerDescriptor {
            address: Address::from_bytes(id),
            static_x25519: [0x33; 32],
            socket_addr: "8.8.4.4:9501".parse().unwrap(),
        };
        relay.register_peer(desc, NatTopology::PublicDirect(desc.socket_addr));
    }
    assert_eq!(relay.peer_count(), HolePunchRelay::MAX_PEERS);

    // 3. `query_mainline_dht_endpoints` verifies the 2-byte KRPC `t` transaction ID and sender.
    let router_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let attacker_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let router_addr = router_sock.local_addr().unwrap();
    let poisoned_peer: SocketAddrV4 = "6.6.6.6:9501".parse().unwrap();
    let genuine_peer: SocketAddrV4 = "8.8.8.8:9501".parse().unwrap();
    let info_hash = rendezvous_info_hash("credits-mainnet", 1, 21_000);

    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 1_500];
        let (n, client_addr) = router_sock.recv_from(&mut buf).unwrap();
        let q = decode_krpc_peers_and_nodes(&buf[..n]).unwrap();
        assert_eq!(q.tx_id.len(), 2);

        // Attacker from an unqueried socket replays the exact `tx_id` with a poisoned peer:
        let spoof_src_reply =
            encode_get_peers_response(&q.tx_id, &[0xaa; 20], &[poisoned_peer], &[], b"");
        attacker_sock
            .send_to(&spoof_src_reply, client_addr)
            .unwrap();

        // Router sends a forged reply with wrong 2-byte `tx_id`:
        let wrong_tx = [q.tx_id[0].wrapping_add(1), q.tx_id[1]];
        let wrong_tx_reply =
            encode_get_peers_response(&wrong_tx, &[0xbb; 20], &[poisoned_peer], &[], b"");
        router_sock.send_to(&wrong_tx_reply, client_addr).unwrap();

        // Router now sends the genuine reply echoing `q.tx_id`:
        let genuine_reply =
            encode_get_peers_response(&q.tx_id, &[0xcc; 20], &[genuine_peer], &[], b"");
        router_sock.send_to(&genuine_reply, client_addr).unwrap();
    });

    let found = query_mainline_dht_endpoints(
        &[router_addr],
        &[0x55; 20],
        &info_hash,
        None,
        Duration::from_millis(400),
    )
    .unwrap();
    handle.join().unwrap();
    assert_eq!(found, vec![SocketAddr::V4(genuine_peer)]);
}

/// The discovery parsers read packets from anyone on the internet or the LAN: Mainline DHT
/// KRPC, LAN beacons, hole-punch plans and multi-transport peer records. Hostile bytes get
/// `None` or a value, never a panic.
#[test]
fn hostile_discovery_packets_never_panic() {
    use crate::multi_transport::{MultiTransportPeerRecord, TransportLocator};
    use crate::wire_test_kit::{XorShift, assert_never_panics, hostile_variants, length_bombs};

    let mut rng = XorShift::new(0x4b52_5043_0006);
    let mut tried = 0;
    let node = MainlineDhtNode {
        node_id: [7; 20],
        addr: "1.2.3.4:6881".parse().unwrap(),
    };
    let peers: Vec<std::net::SocketAddrV4> = vec![
        "5.6.7.8:9000".parse().unwrap(),
        "9.9.9.9:1".parse().unwrap(),
    ];
    let krpc = [
        encode_get_peers(b"aa", &[1; 20], &[2; 20]),
        encode_find_node(b"bb", &[1; 20], &[3; 20]),
        encode_announce_peer(b"cc", &[1; 20], &[2; 20], 9000, b"tok", true),
        encode_get_peers_response(b"dd", &[4; 20], &peers, &[node, node], b"token"),
    ];
    for valid in &krpc {
        assert!(decode_krpc_peers_and_nodes(valid).is_some());
        let inputs = hostile_variants(&mut rng, valid, 6_000).chain(length_bombs(valid));
        tried += assert_never_panics("KRPC packet", inputs, decode_krpc_peers_and_nodes);
    }
    // Bencode built from random tokens, so the parser goes deep and long.
    let tokens: [&[u8]; 9] = [
        b"d", b"l", b"e", b"i-12e", b"i0e", b"1:y", b"1:r", b"3:abc", b"0:",
    ];
    let nested = (0..20_000).map(|_| {
        let mut m = Vec::new();
        for _ in 0..rng.below(400) {
            m.extend_from_slice(tokens[rng.below(tokens.len())]);
        }
        m
    });
    let nested: Vec<_> = nested.collect();
    tried += assert_never_panics("bencode", nested, decode_krpc_peers_and_nodes);

    let lan = LanRendezvousFrame {
        node_address: Address::from_bytes([3; 32]),
        static_x25519: [4; 32],
        p2p_port: 9500,
        nonce: 77,
    }
    .encode("xcr-test", 1);
    let inputs = hostile_variants(&mut rng, &lan, 3_000).chain(length_bombs(&lan));
    tried += assert_never_panics("LAN beacon", inputs, |b| {
        LanRendezvousFrame::decode(b, "xcr-test", 1)
    });

    let plan = HolePunchPlan {
        session_nonce: 1,
        target_peer: Address::from_bytes([5; 32]),
        target_static_x25519: [6; 32],
        target_external_addr: "[2001:4860::1]:9501".parse().unwrap(),
        probe_packets: 2,
        retry_spacing_ms: 25,
    }
    .encode();
    let inputs = hostile_variants(&mut rng, &plan, 3_000).chain(length_bombs(&plan));
    tried += assert_never_panics("hole-punch plan", inputs, HolePunchPlan::decode);

    let record = MultiTransportPeerRecord {
        node_address: Address::from_bytes([8; 32]),
        locators: vec![
            TransportLocator::UdpIpv4 {
                ip: [1, 2, 3, 4],
                port: 9,
            },
            TransportLocator::DelayTolerantBundle {
                endpoint_id: "dtn://relay".to_owned(),
                one_way_light_secs: 3,
            },
            TransportLocator::BleLocalMesh([1; 6]),
        ],
    }
    .to_bytes()
    .unwrap();
    let inputs = hostile_variants(&mut rng, &record, 3_000).chain(length_bombs(&record));
    tried += assert_never_panics("peer record", inputs, MultiTransportPeerRecord::from_bytes);

    let random: Vec<_> = (0..30_000).map(|_| rng.bytes_between(0, 600)).collect();
    tried += assert_never_panics("random KRPC", random.clone(), decode_krpc_peers_and_nodes);
    tried += assert_never_panics("random plan", random.clone(), HolePunchPlan::decode);
    tried += assert_never_panics(
        "random record",
        random,
        MultiTransportPeerRecord::from_bytes,
    );
    println!("{tried} hostile discovery packets handled without a panic");
}

/// Whether this host has IPv6 loopback. Without it an IPv6 test is skipped, except where
/// `XCR_REQUIRE_IPV6=1` (CI) says the host must have it: then the test fails.
fn ipv6_or_skip(test: &str) -> bool {
    match UdpSocket::bind("[::1]:0") {
        Ok(_) => true,
        Err(e) => {
            assert!(
                std::env::var("XCR_REQUIRE_IPV6").as_deref() != Ok("1"),
                "{test}: XCR_REQUIRE_IPV6=1 but this host can't bind [::1]: {e}"
            );
            eprintln!("{test}: skipped, no IPv6 loopback here ({e})");
            false
        }
    }
}

/// BEP 32: an IPv6 DHT node's `nodes6` contacts and 18-byte `values` survive the round trip,
/// and contacts no one could be reached at (unspecified, multicast, port 0) are dropped.
#[test]
fn bep32_nodes6_and_ipv6_values_round_trip() {
    let contact = |id: u8, addr: &str| MainlineDhtNode6 {
        node_id: [id; 20],
        addr: addr.parse().unwrap(),
    };
    let good = contact(1, "[2001:db8::7]:6881");
    let peer: SocketAddrV6 = "[2001:db8::42]:9501".parse().unwrap();
    let reply = encode_get_peers_response_v6(
        b"t6",
        &[9; 20],
        &[peer],
        &[
            good,
            contact(2, "[::]:6881"),
            contact(3, "[ff02::1]:6881"),
            contact(4, "[2001:db8::8]:0"),
        ],
        b"tok",
    );
    let r = decode_krpc_peers_and_nodes(&reply).unwrap();
    assert_eq!(r.tx_id, b"t6");
    assert_eq!(r.nodes6, vec![good]);
    assert!(r.nodes.is_empty());
    assert_eq!(r.peers, vec![SocketAddr::V6(peer)]);
    assert_eq!(r.token.as_deref(), Some(&b"tok"[..]));
    // A `nodes6` whose length is not a whole number of contacts is ignored.
    let mut bad = encode_get_peers_response_v6(b"t7", &[9; 20], &[], &[good], b"");
    let at = bad.windows(6).position(|w| w == b"nodes6").unwrap();
    // "6:nodes6" then "38:<contact>": change the length prefix to 37 and drop a byte.
    bad.splice(at + 6..at + 9, b"37:".iter().copied());
    bad.remove(at + 9);
    assert!(
        decode_krpc_peers_and_nodes(&bad).is_none_or(|r| r.nodes6.is_empty()),
        "a truncated nodes6 gives no contacts"
    );
}

/// The DHT walk follows IPv6 contacts (`nodes6`) on an IPv6 socket, over real `[::1]` sockets.
#[test]
fn an_ipv6_dht_walk_follows_nodes6_to_a_peer() {
    if !ipv6_or_skip("an_ipv6_dht_walk_follows_nodes6_to_a_peer") {
        return;
    }
    let info_hash = rendezvous_info_hash("credits-mainnet", 1, 20_501);
    let router = UdpSocket::bind("[::1]:0").unwrap();
    let closer = UdpSocket::bind("[::1]:0").unwrap();
    let router_addr = router.local_addr().unwrap();
    let SocketAddr::V6(closer_v6) = closer.local_addr().unwrap() else {
        unreachable!()
    };
    let advertised: SocketAddrV6 = "[2001:db8::200]:9501".parse().unwrap();
    let server = std::thread::spawn(move || {
        let mut buf = [0u8; 1_500];
        let (n, src) = router.recv_from(&mut buf).unwrap();
        let q = decode_krpc_peers_and_nodes(&buf[..n]).unwrap();
        let reply = encode_get_peers_response_v6(
            &q.tx_id,
            &[0x10; 20],
            &[],
            &[MainlineDhtNode6 {
                node_id: info_hash,
                addr: closer_v6,
            }],
            b"",
        );
        router.send_to(&reply, src).unwrap();
        let (n, src) = closer.recv_from(&mut buf).unwrap();
        let q = decode_krpc_peers_and_nodes(&buf[..n]).unwrap();
        let reply = encode_get_peers_response_v6(&q.tx_id, &info_hash, &[advertised], &[], b"");
        closer.send_to(&reply, src).unwrap();
    });
    let found = query_mainline_dht_endpoints(
        &[router_addr],
        &[0x42; 20],
        &info_hash,
        None,
        Duration::from_millis(500),
    )
    .unwrap();
    assert_eq!(found, vec![SocketAddr::V6(advertised)]);
    server.join().unwrap();
}
