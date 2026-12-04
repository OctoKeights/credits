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

//! **Peer identity in the transport handshake, against a real node process.**
//!
//! The test plays a stranger on the network and speaks the handshake to a running node packet
//! by packet. The node must answer nothing but the current handshake for its own network, must
//! not count the stranger as a peer until it has proven a hybrid identity over the whole
//! handshake, and must itself prove the identity it announced when it started (`peer_id`).

use std::env;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use xcr_crypto::{
    HandshakeAuth, InitiatorHandshake, PeerIdentity, handshake_network_id, os_random_32,
};
use xcr_net::{
    ChannelTag, NodeRpcRequest, NodeRpcResponse, P2pHandshakePacket, P2pMessage, UdpQuicEndpoint,
    hello_chain_id_hash, rpc_call,
};
use xcr_node::{MeshPeerConfig, NetworkProfile, run_mesh_peer};

const ENV_NODE_DATADIR: &str = "XCR_TEST_HANDSHAKE_IDENTITY_DATADIR";
const NETWORK: NetworkProfile = NetworkProfile::TestnetBeta;

struct RunningNode {
    child: Option<Child>,
    _stdout: Option<BufReader<ChildStdout>>,
    addr: SocketAddr,
    /// The identity the node announced on its `READY` line.
    peer_id: String,
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_node(data_dir: &Path) -> RunningNode {
    let mut child = Command::new(env::current_exe().expect("test binary"))
        .arg("--exact")
        .arg("a_node_gives_a_session_only_to_a_proven_hybrid_identity")
        .arg("--nocapture")
        .env(ENV_NODE_DATADIR, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn node process");
    let mut reader = BufReader::new(child.stdout.take().expect("node stdout"));
    let mut node = RunningNode {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
        peer_id: String::new(),
    };
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).expect("read READY") > 0,
            "node exited before READY"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            let mut words = rest.split_whitespace();
            node.addr = words
                .next()
                .expect("bind address")
                .parse()
                .expect("socket address");
            node.peer_id = words
                .find_map(|w| w.strip_prefix("peer_id="))
                .expect("peer_id")
                .to_owned();
            node._stdout = Some(reader);
            return node;
        }
    }
}

/// How many peers the node says it is connected to.
fn connected_peers(node: SocketAddr) -> u32 {
    match rpc_call(
        node,
        &NodeRpcRequest::GetNetworkTelemetry,
        Duration::from_secs(2),
    ) {
        Ok(NodeRpcResponse::NetworkTelemetry {
            connected_peers, ..
        }) => connected_peers,
        other => panic!("no telemetry from the node: {other:?}"),
    }
}

fn send(endpoint: &mut UdpQuicEndpoint, node: SocketAddr, payload: &[u8]) {
    endpoint
        .send_1rtt_raw(node, ChannelTag::P2pHandshake, payload)
        .expect("send handshake packet");
}

/// The next handshake packet from the node, or `None` if it sends none within `wait`.
fn next_handshake_packet(
    endpoint: &mut UdpQuicEndpoint,
    node: SocketAddr,
    wait: Duration,
) -> Option<P2pHandshakePacket> {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        let Ok((src, pkt)) = endpoint.recv_packet() else {
            continue;
        };
        if src == node && pkt.frame.channel == ChannelTag::P2pHandshake {
            return Some(P2pHandshakePacket::decode(&pkt.frame.payload).expect("a current flight"));
        }
    }
    None
}

#[test]
fn a_node_gives_a_session_only_to_a_proven_hybrid_identity() {
    // Child process: run one node.
    if let Ok(dir) = env::var(ENV_NODE_DATADIR) {
        run_mesh_peer(MeshPeerConfig {
            network: NETWORK,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: PathBuf::from(dir),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        })
        .expect("run node");
        return;
    }

    let dir = env::temp_dir().join(format!("xcr-handshake-identity-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let node = spawn_node(&dir);
    let quiet = Duration::from_millis(300);
    let network_id = handshake_network_id(NETWORK.chain_id(), NETWORK.run());
    let me = PeerIdentity::from_seed(os_random_32());
    let mut endpoint = UdpQuicEndpoint::bind_loopback(0x5712, Duration::from_millis(50)).unwrap();
    assert_eq!(connected_peers(node.addr), 0);

    // 1. The retired version-1 handshake (tag 1, 6,674 bytes) gets no answer, whatever it holds.
    let mut version1 = vec![0x42u8; 1 + 6_674];
    version1[0] = 1;
    send(&mut endpoint, node.addr, &version1);
    assert!(next_handshake_packet(&mut endpoint, node.addr, quiet).is_none());

    // 2. Flight 1 must echo the cookie the node hands this address: without one, or with one
    //    made up, it gets no answer. With the node's cookie it can be sent.
    let (_, init) = InitiatorHandshake::start(&me, &network_id, &os_random_32());
    for cookie in [[0u8; 8], [0x17; 8]] {
        let init = init.clone();
        send(
            &mut endpoint,
            node.addr,
            &P2pHandshakePacket::Init { cookie, init }.encode(),
        );
        assert!(next_handshake_packet(&mut endpoint, node.addr, quiet).is_none());
    }
    assert!(endpoint.request_cookie(node.addr).unwrap());
    let deadline = Instant::now() + Duration::from_secs(5);
    while endpoint.peer_cookie(&node.addr).is_none() && Instant::now() < deadline {
        let _ = endpoint.recv_packet();
    }
    let cookie = endpoint
        .peer_cookie(&node.addr)
        .expect("the node answers a cookie request");

    // 2b. A current flight 1 for another network, or another run of this one, gets no answer.
    for other in [
        handshake_network_id(NetworkProfile::Mainnet.chain_id(), 1),
        handshake_network_id(NETWORK.chain_id(), NETWORK.run() + 1),
    ] {
        let (_, init) = InitiatorHandshake::start(&me, &other, &os_random_32());
        send(
            &mut endpoint,
            node.addr,
            &P2pHandshakePacket::Init { cookie, init }.encode(),
        );
        assert!(next_handshake_packet(&mut endpoint, node.addr, quiet).is_none());
    }

    // 3. A flight 1 for this network is answered with flight 2 and nothing else: it names no
    //    identity, so the node has no new peer. The same flight again gets the same answer.
    let (_, init) = InitiatorHandshake::start(&me, &network_id, &os_random_32());
    let flight1 = P2pHandshakePacket::Init { cookie, init }.encode();
    send(&mut endpoint, node.addr, &flight1);
    let Some(P2pHandshakePacket::Resp(resp)) =
        next_handshake_packet(&mut endpoint, node.addr, Duration::from_secs(5))
    else {
        panic!("the node did not answer flight 1 with flight 2");
    };
    send(&mut endpoint, node.addr, &flight1);
    let again = next_handshake_packet(&mut endpoint, node.addr, Duration::from_secs(5));
    assert_eq!(again, Some(P2pHandshakePacket::Resp(resp.clone())));
    assert_eq!(connected_peers(node.addr), 0);

    // 4. A flight 3 that was changed on the way, or that belongs to another handshake, gets no
    //    answer and makes no peer. (A fresh handshake, so the waits below fit in its lifetime.)
    let (mut state, init) = InitiatorHandshake::start(&me, &network_id, &os_random_32());
    send(
        &mut endpoint,
        node.addr,
        &P2pHandshakePacket::Init { cookie, init }.encode(),
    );
    let Some(P2pHandshakePacket::Resp(resp)) =
        next_handshake_packet(&mut endpoint, node.addr, Duration::from_secs(5))
    else {
        panic!("the node did not answer a new flight 1 with flight 2");
    };
    let flight3 = state
        .answer(&me, &resp)
        .expect("flight 2 from an honest node");
    let mut changed = flight3.to_bytes();
    changed[100] ^= 1;
    let changed = HandshakeAuth::from_bytes(&changed).unwrap();
    let (mut elsewhere, _) = InitiatorHandshake::start(&me, &network_id, &os_random_32());
    let from_elsewhere = elsewhere.answer(&me, &resp).unwrap();
    for forged in [changed, from_elsewhere] {
        send(
            &mut endpoint,
            node.addr,
            &P2pHandshakePacket::InitiatorAuth(forged).encode(),
        );
        assert!(next_handshake_packet(&mut endpoint, node.addr, quiet).is_none());
    }
    assert_eq!(connected_peers(node.addr), 0);

    // 5. The real flight 3 is answered with the node's own proof. The identity it proves is
    //    the one the node announced when it started, and only now is the stranger a peer.
    let real = P2pHandshakePacket::InitiatorAuth(flight3).encode();
    send(&mut endpoint, node.addr, &real);
    let Some(P2pHandshakePacket::ResponderAuth(flight4)) =
        next_handshake_packet(&mut endpoint, node.addr, Duration::from_secs(5))
    else {
        panic!("the node did not answer a proven flight 3 with flight 4");
    };
    let (mut cipher, proven) = state
        .finish(&me, &flight4)
        .expect("the node's identity proof");
    assert_eq!(proven.address().to_string(), node.peer_id);
    assert_eq!(connected_peers(node.addr), 1);

    // 6. The same flight 3 again is not a second handshake.
    send(&mut endpoint, node.addr, &real);
    assert!(next_handshake_packet(&mut endpoint, node.addr, quiet).is_none());
    assert_eq!(connected_peers(node.addr), 1);

    // 7. The session works: the node answers our `Hello` with its own, under the session keys.
    let hello = P2pMessage::Hello {
        chain_id_hash: hello_chain_id_hash(NETWORK.chain_id(), NETWORK.run()),
        protocol_version: 1,
        max_known_version: 1,
        build_number: 0,
        feature_bits: 0,
    };
    endpoint
        .send_1rtt_raw(
            node.addr,
            ChannelTag::P2pEncryptedMesh,
            &cipher.seal(&hello.encode()),
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut node_said_hello = false;
    while !node_said_hello && Instant::now() < deadline {
        let Ok((src, pkt)) = endpoint.recv_packet() else {
            continue;
        };
        if src == node.addr
            && pkt.frame.channel == ChannelTag::P2pEncryptedMesh
            && let Some(plain) = cipher.open(&pkt.frame.payload)
        {
            node_said_hello = matches!(
                P2pMessage::decode(&plain),
                Some(P2pMessage::Hello { chain_id_hash, .. })
                    if chain_id_hash == hello_chain_id_hash(NETWORK.chain_id(), NETWORK.run())
            );
        }
    }
    assert!(
        node_said_hello,
        "no Hello from the node over the new session"
    );

    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}
