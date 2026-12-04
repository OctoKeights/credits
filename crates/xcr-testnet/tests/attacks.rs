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

//! Attack tests (`docs/TESTING.md` §4): each known weakness, attempted against real `xcr-node`
//! processes in a test network. Each test passes only if the node refuses the attack, and each
//! also checks that the honest form of the same request still works.
//!
//! The first three weaknesses come from the external audit of December 2026; the fourth, a
//! minority sealing an Epoch 0 of its own, from the network harness. All are fixed on `main`,
//! so their claims are active (`docs/CLAIMS.md`, `CLAIM-ATK-01` to `CLAIM-ATK-04`).

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_crypto::{
    InitiatorHandshake, PeerIdentity, SessionCipher, handshake_network_id, os_random_32,
};
use xcr_net::{
    ChannelTag, NodeRpcRequest, NodeRpcResponse, P2pHandshakePacket, P2pMessage, SealReserves,
    SyncItem, UdpQuicEndpoint, hello_chain_id_hash, rpc_call,
};
use xcr_testnet::{Config, NETWORK, Pocket, Testnet, wait_for};
use xcr_types::{Amount, DEFAULT_POCKET_DAILY_LIMIT, EpochId, Hash32, PocketState};

const WAIT: Duration = Duration::from_secs(90);
/// How long to listen for an answer that must not come.
const QUIET: Duration = Duration::from_millis(400);

fn xcr(credits: u64) -> Amount {
    Amount::from_credits(credits).unwrap()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A stranger speaking the peer protocol to one node, packet by packet.
struct Stranger {
    endpoint: UdpQuicEndpoint,
    identity: PeerIdentity,
    node: SocketAddr,
}

impl Stranger {
    fn new(node: SocketAddr) -> Self {
        Self {
            endpoint: UdpQuicEndpoint::bind_loopback(0x5a77, Duration::from_millis(50)).unwrap(),
            identity: PeerIdentity::from_seed(os_random_32()),
            node,
        }
    }

    fn network_id() -> Hash32 {
        handshake_network_id(NETWORK.chain_id(), NETWORK.run())
    }

    fn send_handshake(&mut self, packet: &P2pHandshakePacket) {
        self.endpoint
            .send_1rtt_raw(self.node, ChannelTag::P2pHandshake, &packet.encode())
            .unwrap();
    }

    /// The next handshake packet from the node within `wait`.
    fn next_handshake(&mut self, wait: Duration) -> Option<P2pHandshakePacket> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            let Ok((src, pkt)) = self.endpoint.recv_packet() else {
                continue;
            };
            if src == self.node && pkt.frame.channel == ChannelTag::P2pHandshake {
                return P2pHandshakePacket::decode(&pkt.frame.payload);
            }
        }
        None
    }

    /// The cookie the node hands this address.
    fn cookie(&mut self) -> [u8; 8] {
        self.endpoint.request_cookie(self.node).unwrap();
        wait_for("the node answers a cookie request", WAIT, || {
            let _ = self.endpoint.recv_packet();
            self.endpoint.peer_cookie(&self.node)
        })
    }

    /// Runs the whole handshake and the `Hello` exchange, and returns the session.
    fn connect(&mut self) -> SessionCipher {
        let cookie = self.cookie();
        let (mut state, init) =
            InitiatorHandshake::start(&self.identity, &Self::network_id(), &os_random_32());
        self.send_handshake(&P2pHandshakePacket::Init { cookie, init });
        let Some(P2pHandshakePacket::Resp(resp)) = self.next_handshake(WAIT) else {
            panic!("no flight 2 from the node");
        };
        let flight3 = state.answer(&self.identity, &resp).expect("flight 2");
        self.send_handshake(&P2pHandshakePacket::InitiatorAuth(flight3));
        let Some(P2pHandshakePacket::ResponderAuth(flight4)) = self.next_handshake(WAIT) else {
            panic!("no flight 4 from the node");
        };
        let (mut cipher, _) = state.finish(&self.identity, &flight4).expect("flight 4");
        let hello = P2pMessage::Hello {
            chain_id_hash: hello_chain_id_hash(NETWORK.chain_id(), NETWORK.run()),
            protocol_version: 1,
            max_known_version: 1,
            build_number: 0,
            feature_bits: 0,
        };
        self.send(&mut cipher, &hello);
        self.next_message(&mut cipher, WAIT, |m| matches!(m, P2pMessage::Hello { .. }))
            .expect("the node's Hello");
        cipher
    }

    fn send(&mut self, cipher: &mut SessionCipher, msg: &P2pMessage) {
        self.endpoint
            .send_1rtt_raw(
                self.node,
                ChannelTag::P2pEncryptedMesh,
                &cipher.seal(&msg.encode()),
            )
            .unwrap();
    }

    /// The next message from the node that `want` picks, within `wait`.
    fn next_message(
        &mut self,
        cipher: &mut SessionCipher,
        wait: Duration,
        want: impl Fn(&P2pMessage) -> bool,
    ) -> Option<P2pMessage> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            let Ok((src, pkt)) = self.endpoint.recv_packet() else {
                continue;
            };
            if src != self.node || pkt.frame.channel != ChannelTag::P2pEncryptedMesh {
                continue;
            }
            let Some(msg) = cipher
                .open(&pkt.frame.payload)
                .and_then(|plain| P2pMessage::decode(&plain))
            else {
                continue;
            };
            let msg = match msg {
                P2pMessage::ReliableGossip { payload, .. } => match P2pMessage::decode(&payload) {
                    Some(m) => m,
                    None => continue,
                },
                m => m,
            };
            if want(&msg) {
                return Some(msg);
            }
        }
        None
    }
}

/// Proves CLAIM-ATK-01: a stranger that is the first peer a starting node hears from, and so
/// the peer it asks for the network's state, serves it a snapshot for an epoch far ahead with
/// a ledger that pays the stranger a million XCR and no certified seal behind it. The node
/// refuses the whole snapshot and adopts nothing. (A node catching up from honest peers, with
/// their certified seals, is `a_crashed_node_rejoins_through_catch_up_sync` in `network.rs`.)
#[test]
fn catch_up_sync_refuses_a_ledger_without_a_seal_certificate() {
    let net = Testnet::start(Config::new("forged-catch-up", 1));
    // The node's only seed never answers, so the node waits for its first peer to sync from.
    let silent_seed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let victim = net.start_lone_node("victim", &[silent_seed.local_addr().unwrap()]);
    let mut thief = Stranger::new(victim.addr);
    let mut cipher = thief.connect();
    let asked = thief.next_message(&mut cipher, WAIT, |m| {
        matches!(m, P2pMessage::SyncChunkRequest { .. })
    });
    assert!(
        asked.is_some(),
        "the starting node never asked the stranger for its state"
    );
    let thief_key = xcr_contracts::keys::pocket_keypair(&os_random_32());
    let thief_pocket = thief_key.address();
    let forged_epoch = EpochId(10_000);

    // The forged snapshot: a later epoch, a ledger with the thief's million, the seal contents
    // it claims to follow, and no chain of certified seals.
    let items = vec![
        SyncItem::Header {
            active_epoch: forged_epoch,
            settled_epoch: EpochId(forged_epoch.0 - 1),
            active_epoch_seed: Hash32(os_random_32()),
            circulating_supply: xcr(1_000_000),
            total_burned: Amount::ZERO,
            endurance_balance: Amount::ZERO,
            unsettled_fee_bits: 0,
            seal_time_unix: now_unix(),
        },
        SyncItem::Pocket {
            address: thief_pocket,
            public_key: thief_key.public_key(),
            state: PocketState::new(xcr(1_000_000), DEFAULT_POCKET_DAILY_LIMIT),
        },
        SyncItem::SealBody {
            epoch: EpochId(forged_epoch.0 - 1),
            ops: Vec::new(),
            reserves: SealReserves::default(),
            settled_fees: Amount::ZERO,
            shares: Vec::new(),
        },
    ];
    thief.send(
        &mut cipher,
        &P2pMessage::SyncChunkResponse {
            snapshot_id: 0x5eed,
            page: 0,
            total_pages: 1,
            items,
        },
    );

    // Refused, and said so in the node's log.
    let refusal = wait_for("the node refuses the forged state", WAIT, || {
        victim
            .log()
            .lines()
            .find(|l| l.starts_with("[sync] not adopting the state"))
            .map(str::to_owned)
    });
    eprintln!("{refusal}");
    let balance = rpc_call(
        victim.addr,
        &NodeRpcRequest::GetPocket {
            address: thief_pocket,
        },
        Duration::from_secs(2),
    );
    assert!(
        matches!(
            balance,
            Ok(NodeRpcResponse::PocketInfo { found: false, .. })
        ),
        "{balance:?}"
    );
    let Ok(NodeRpcResponse::Status {
        epoch,
        circulating_supply,
        ..
    }) = rpc_call(
        victim.addr,
        &NodeRpcRequest::GetStatus,
        Duration::from_secs(2),
    )
    else {
        panic!("the node no longer answers");
    };
    assert!(epoch < forged_epoch);
    assert!(circulating_supply < xcr(1_000_000));
    drop(net);
}

/// Proves CLAIM-ATK-02: handshakes that do not echo a cookie the node handed to the sender's
/// own address get no answer at all, so a sender with a forged address cannot make the node do
/// ML-KEM or X25519 work: no cookie, a made-up cookie, and a real cookie replayed from another
/// address are all ignored, a flood of them leaves the node answering and sealing, and the
/// same flight 1 with the sender's own cookie is answered.
#[test]
fn spoofed_handshakes_force_no_key_exchange() {
    let net = Testnet::start(Config::new("spoofed-handshakes", 3));
    let all = net.all();
    net.wait_for_epoch(&all, 1, WAIT);
    let node = net.addr(1);
    let mut honest = Stranger::new(node);
    let mut spoofer = Stranger::new(node);
    let (_, init) =
        InitiatorHandshake::start(&spoofer.identity, &Stranger::network_id(), &os_random_32());

    // A made-up cookie, and the honest stranger's real cookie sent from another address.
    let real_cookie = honest.cookie();
    for cookie in [[0u8; 8], [0x17; 8], real_cookie] {
        spoofer.send_handshake(&P2pHandshakePacket::Init {
            cookie,
            init: init.clone(),
        });
        assert!(
            spoofer.next_handshake(QUIET).is_none(),
            "flight 1 with cookie {cookie:?} from the wrong address was answered"
        );
    }

    // A flood of forged flight 1s: no answers, and the node keeps working.
    let started = net.epoch(1).unwrap();
    for n in 0..2_000u32 {
        let mut cookie = [0u8; 8];
        cookie[..4].copy_from_slice(&n.to_le_bytes());
        spoofer.send_handshake(&P2pHandshakePacket::Init {
            cookie,
            init: init.clone(),
        });
    }
    assert!(
        spoofer.next_handshake(QUIET).is_none(),
        "a forged flight 1 was answered"
    );
    let asked = Instant::now();
    assert!(
        rpc_call(node, &NodeRpcRequest::GetStatus, Duration::from_secs(2)).is_ok(),
        "the node stopped answering"
    );
    assert!(asked.elapsed() < Duration::from_secs(2));
    net.wait_for_epoch(&all, started + 2, WAIT);

    // The honest stranger's own cookie, from its own address: flight 2 comes back.
    let (_, init) =
        InitiatorHandshake::start(&honest.identity, &Stranger::network_id(), &os_random_32());
    honest.send_handshake(&P2pHandshakePacket::Init {
        cookie: real_cookie,
        init,
    });
    assert!(matches!(
        honest.next_handshake(WAIT),
        Some(P2pHandshakePacket::Resp(_))
    ));
}

/// Signs a free transfer from `from` and sends it to node `via`; true if it was accepted.
fn free_transfer(
    net: &Testnet,
    from: &Pocket,
    to: &Pocket,
    amount: Amount,
    slot: u8,
    via: usize,
) -> bool {
    let day = now_unix() / 86_400;
    let (sender, sender_pubkey, tx_id, sig65) = xcr_contracts::free_transfers::sign_free_transfer(
        &NETWORK.chain_domain(),
        &from.seed,
        &to.address,
        day,
        slot,
        amount,
    )
    .unwrap();
    let resp = rpc_call(
        net.addr(via),
        &NodeRpcRequest::FreeDailyTransfer {
            tx_id,
            sender,
            sender_pubkey,
            recipient: to.address,
            utc_day: day,
            slot_index: slot,
            amount,
            sig65,
        },
        xcr_net::CONTRACT_SEAL_PATIENCE,
    )
    .expect("the node answers a free transfer");
    matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    )
}

/// Proves CLAIM-ATK-03: one coin cannot be hopped through new Pockets for free. A Pocket may
/// make a fee-free transfer only if it keeps 1 XCR after it, so the coin a new Pocket was given
/// stays where it is: passing on all of it, or part, is refused on every node. A Pocket is
/// opened only with its own key's signature, so nobody opens Pockets for keys they do not
/// hold. A free transfer that leaves the minimum behind, and a signed registration, go through.
#[test]
fn hopping_one_coin_through_new_pockets_earns_no_free_transfers() {
    let net = Testnet::start(Config::new("free-transfer-farming", 4));
    let all = net.all();
    net.wait_for_epoch(&all, 1, WAIT);

    // A registration signed by another key opens nothing.
    let (address, public_key, _) = xcr_contracts::pocket_registration::sign_pocket_registration(
        &NETWORK.chain_domain(),
        &[0x0b; 32],
        DEFAULT_POCKET_DAILY_LIMIT,
        Amount::ZERO,
    );
    let (_, _, other_signature) = xcr_contracts::pocket_registration::sign_pocket_registration(
        &NETWORK.chain_domain(),
        &[0x0c; 32],
        DEFAULT_POCKET_DAILY_LIMIT,
        Amount::ZERO,
    );
    let forged = rpc_call(
        net.addr(0),
        &NodeRpcRequest::RegisterPocket {
            address,
            public_key,
            grant_from_miner: Amount::ZERO,
            daily_limit: DEFAULT_POCKET_DAILY_LIMIT,
            signature: other_signature,
        },
        xcr_net::CONTRACT_SEAL_PATIENCE,
    );
    assert!(
        !matches!(forged, Ok(NodeRpcResponse::PocketInfo { found: true, .. })),
        "{forged:?}"
    );

    let alice = net.open_pocket([0xa1; 32], xcr(20), 0);
    let hop1 = net.open_pocket([0xb2; 32], Amount::ZERO, 1);
    let hop2 = net.open_pocket([0xc3; 32], Amount::ZERO, 2);
    net.wait_for_balance(&alice.address, xcr(20), &all, WAIT);
    net.wait_for_balance(&hop2.address, Amount::ZERO, &all, WAIT);
    assert_eq!(net.balance(&address, 0), None);

    // Honest: Alice gives one coin away for free and keeps more than the minimum.
    assert!(free_transfer(&net, &alice, &hop1, xcr(1), 0, 0));
    net.wait_for_balance(&hop1.address, xcr(1), &all, WAIT);
    net.wait_for_balance(&alice.address, xcr(19), &all, WAIT);

    // The hop: the new Pocket passes the coin on, whole or in part, for free. Refused.
    assert!(!free_transfer(&net, &hop1, &hop2, xcr(1), 0, 1));
    assert!(!free_transfer(
        &net,
        &hop1,
        &hop2,
        Amount::from_bits(500_000),
        0,
        2
    ));
    // Nor can Alice spend her own minimum on fee-free transfers.
    assert!(!free_transfer(
        &net,
        &alice,
        &hop1,
        Amount::from_bits(18_500_000),
        1,
        3
    ));

    net.wait_for_sealed_epochs(&all, 1, WAIT);
    net.wait_for_agreement(&all, WAIT);
    for i in all {
        assert_eq!(net.balance(&hop1.address, i), Some(xcr(1)), "node {i}");
        assert_eq!(
            net.balance(&hop2.address, i),
            Some(Amount::ZERO),
            "node {i}"
        );
        assert_eq!(net.balance(&alice.address, i), Some(xcr(19)), "node {i}");
    }
}

/// Proves CLAIM-ATK-04: a minority that seals an Epoch 0 of its own cannot pull honest nodes
/// onto it. Seven nodes start together, split from the first moment into four and three: each
/// side seals an Epoch 0 from its own miners and certifies seals after it. The split heals at
/// once, while the four may still hold their Epoch 0 provisionally, and the three keep sending
/// their certified seals. None of the minority's certificates is signed by the four's committee,
/// so the four stay on their own chain, agree on one state and keep sealing (the honest case);
/// no node of the four ever takes the minority's state (the refused case).
#[test]
fn a_minority_that_seals_its_own_epoch_0_cannot_pull_honest_nodes_onto_it() {
    let mut config = Config::new("minority-epoch-0", 7);
    config.founders = 7;
    let (honest, minority) = (vec![0, 1, 2, 3], vec![4, 5, 6]);
    config.split_at_start = vec![honest.clone(), minority.clone()];
    let net = Testnet::start(config);
    // Both sides have sealed an Epoch 0 of their own (`Testnet::start` waits for Epoch 1).
    net.heal();

    // The minority goes on sealing its own chain, which it certifies among itself.
    net.wait_for_epoch(&minority, 3, WAIT);
    let theirs = net.wait_for_agreement(&minority, WAIT);

    // The honest nodes keep their Epoch 0, agree on one state and keep sealing.
    let ours = net.wait_for_agreement(&honest, WAIT);
    net.wait_for_epoch(&honest, ours.epoch.0 + 3, WAIT);
    let ours = net.wait_for_agreement(&honest, WAIT);
    assert_ne!(ours.state_root, theirs.state_root);

    // No honest node ever holds the minority's state: each is read while the minority's nodes
    // are read too, and no root they report is one an honest node reports.
    let until = Instant::now() + Duration::from_secs(6);
    while Instant::now() < until {
        let minority_roots: Vec<Hash32> = minority
            .iter()
            .filter_map(|&i| net.status(i))
            .map(|s| s.state_root)
            .collect();
        for &i in &honest {
            let status = net.status(i).expect("an honest node answers");
            assert!(
                !minority_roots.contains(&status.state_root),
                "honest node {i} took the minority's state at epoch {}",
                status.epoch.0
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    net.wait_for_agreement(&honest, WAIT);
}
