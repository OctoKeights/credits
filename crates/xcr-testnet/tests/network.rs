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

//! Network scenarios (`docs/TESTING.md` §3): a private network of real `xcr-node` processes,
//! driven from start to finish through the wallet requests and peer traffic of the real
//! network. Each test proves how the network behaves as a whole (`docs/CLAIMS.md`, proof
//! `network`).

use std::time::Duration;

use xcr_net::NodeRpcResponse;
use xcr_testnet::{Config, LinkConditions, Testnet, recipient};
use xcr_types::Amount;

/// Long enough for a debug build on a busy runner; the waits end as soon as their condition
/// holds.
const WAIT: Duration = Duration::from_secs(90);

fn xcr(credits: u64) -> Amount {
    Amount::from_credits(credits).unwrap()
}

/// Proves CLAIM-NET-01: a payment sent to one node of seven is final, every node applies it and
/// the seven agree on one state; a payment the sender cannot cover is refused and no node
/// applies it. The links between the nodes carry latency and jitter.
#[test]
fn payments_confirm_across_the_network() {
    let net = Testnet::start(Config::default());
    let all = net.all();
    net.set_conditions(LinkConditions {
        latency: Duration::from_millis(15),
        jitter: Duration::from_millis(15),
        loss_ppm: 0,
    });
    net.wait_for_agreement(&all, WAIT);

    // Alice opens her Pocket through node 2; it exists on every node from the next seal.
    let (alice, alice_addr) = net.new_wallet("alice", [0x7a; 32], 2);
    net.wait_for_balance(&alice_addr, xcr(20), &all, WAIT);

    // She pays through node 5. The committee's votes make it final, and every node applies it.
    let receipt = net
        .pay(
            &alice,
            &recipient("shop"),
            Amount::from_chips(750).unwrap(),
            Amount::from_bits(1_000),
            5,
        )
        .expect("node 5 answers the payment");
    let NodeRpcResponse::FastPayReceipt {
        accepted, message, ..
    } = receipt
    else {
        panic!("expected a payment receipt, got {receipt:?}");
    };
    assert!(accepted, "the payment was refused: {message}");
    let left = Amount::from_bits(20_000_000 - 7_500_000 - 1_000);
    net.wait_for_balance(&alice_addr, left, &all, WAIT);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert_eq!(agreed.finalized_tx_count, 1);

    // More than she holds is refused, through any node, and changes nothing anywhere.
    let refused = net.pay(
        &alice,
        &recipient("shop"),
        xcr(13),
        Amount::from_bits(1_000),
        6,
    );
    assert!(
        !matches!(
            refused,
            Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. })
        ),
        "a payment of more than the balance was accepted: {refused:?}"
    );
    net.wait_for_sealed_epochs(&all, 1, WAIT);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert_eq!(agreed.finalized_tx_count, 1);
    for i in all {
        assert_eq!(net.balance(&alice_addr, i), Some(left), "node {i}");
    }
}

/// Proves CLAIM-NET-02: seven nodes seal epoch after epoch, each seal reaches every node, and
/// every node's miner wallet is paid on every node. What the seals mint goes to the miners and
/// to nobody else: their wallets hold the whole supply.
#[test]
fn epochs_seal_and_every_miner_is_paid() {
    let net = Testnet::start(Config::default());
    let all = net.all();
    net.wait_for_sealed_epochs(&all, 3, WAIT);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert!(agreed.epoch.0 >= 3);
    assert!(!agreed.circulating_supply.is_zero());

    // Read every balance from one state: the nodes keep sealing, so read until two rounds
    // agree with a status taken between them.
    let (status, paid) = loop {
        let before = net.wait_for_agreement(&all, WAIT);
        let paid: Vec<Vec<Option<Amount>>> = all
            .iter()
            .map(|&miner| {
                all.iter()
                    .map(|&via| net.miner_balance(miner, via))
                    .collect()
            })
            .collect();
        let after = net.wait_for_agreement(&all, WAIT);
        if before == after {
            break (after, paid);
        }
    };
    let mut total = Amount::ZERO;
    for (miner, on_each_node) in paid.iter().enumerate() {
        let balance = on_each_node[0].unwrap_or(Amount::ZERO);
        assert!(!balance.is_zero(), "node {miner}'s miner was never paid");
        assert!(
            on_each_node.iter().all(|b| *b == Some(balance)),
            "the nodes disagree on node {miner}'s rewards: {on_each_node:?}"
        );
        total = total.saturating_add(balance);
    }
    assert_eq!(
        total, status.circulating_supply,
        "the miners hold exactly what was minted"
    );
}

/// Proves CLAIM-NET-03: a node that crashes, misses more seals than its peers keep to replay,
/// and a payment, starts again from its own data folder and catches up through a certified
/// snapshot to the same state as the rest, then keeps sealing with them.
#[test]
fn a_crashed_node_rejoins_through_catch_up_sync() {
    let mut net = Testnet::start(Config::default());
    let all = net.all();
    net.wait_for_agreement(&all, WAIT);
    let (alice, alice_addr) = net.new_wallet("alice", [0x3c; 32], 1);
    net.wait_for_balance(&alice_addr, xcr(20), &all, WAIT);

    net.kill(4);
    let others: Vec<usize> = net.running();
    let crashed_at = net.status(0).unwrap().epoch.0;
    let receipt = net
        .pay(
            &alice,
            &recipient("rent"),
            xcr(5),
            Amount::from_bits(1_000),
            0,
        )
        .expect("node 0 answers the payment");
    assert!(
        matches!(
            receipt,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "{receipt:?}"
    );
    // More than the 8 seals a node keeps to hand a peer one by one.
    net.wait_for_epoch(&others, crashed_at + 10, WAIT);

    net.restart(4);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert!(agreed.epoch.0 >= crashed_at + 10);
    assert_eq!(agreed.finalized_tx_count, 1);
    assert_eq!(
        net.balance(&alice_addr, 4),
        Some(Amount::from_bits(15_000_000 - 1_000))
    );
    // It follows the network from here on.
    net.wait_for_sealed_epochs(&all, 2, WAIT);
    net.wait_for_agreement(&all, WAIT);
}

/// Proves CLAIM-NET-04: when the network splits, the side whose members hold a third of the
/// committee's weight or less seals nothing (two nodes of seven cannot, under the one-third
/// weight cap), so no second history starts; when the split heals, every node ends on one state
/// and the network seals on.
#[test]
fn a_partition_heals_into_one_network() {
    let net = Testnet::start(Config::default());
    let all = net.all();
    net.wait_for_sealed_epochs(&all, 2, WAIT);
    net.wait_for_agreement(&all, WAIT);

    let (many, few) = (&[0, 1, 2, 3, 4][..], &[5, 6][..]);
    net.partition(&[many, few]);
    let stalled: Vec<u64> = few.iter().map(|&i| net.epoch(i).unwrap()).collect();
    // Give the larger side time for several seals.
    let reached = net.epoch(0).unwrap() + 4;
    let until = std::time::Instant::now() + Duration::from_secs(20);
    while std::time::Instant::now() < until && net.epoch(0).is_some_and(|e| e < reached) {
        std::thread::sleep(Duration::from_millis(100));
    }
    // The smaller side has not moved past the epoch it was in, or the one being sealed as the
    // split began.
    for (k, &i) in few.iter().enumerate() {
        let now = net.epoch(i).unwrap();
        assert!(
            now <= stalled[k] + 1,
            "node {i} sealed epochs on its own: {} -> {now}",
            stalled[k]
        );
    }
    assert!(net.relay().counts().cut > 0);

    net.heal();
    let healed = net.wait_for_agreement(&all, WAIT);
    net.wait_for_epoch(&all, healed.epoch.0 + 2, WAIT);
    net.wait_for_agreement(&all, WAIT);
}

/// Twenty nodes over slow, lossy links, with crashes and payments, for a few minutes: run
/// nightly.
#[test]
#[ignore = "long: runs nightly"]
fn twenty_nodes_over_lossy_links_keep_one_state() {
    let mut config = Config::new("twenty", 20);
    config.epoch_ms = 4_000;
    let mut net = Testnet::start(config);
    let all = net.all();
    net.set_conditions(LinkConditions {
        latency: Duration::from_millis(40),
        jitter: Duration::from_millis(40),
        loss_ppm: 20_000,
    });
    let long = Duration::from_secs(300);
    net.wait_for_agreement(&all, long);
    let (alice, alice_addr) = net.new_wallet("alice", [0x51; 32], 7);
    net.wait_for_balance(&alice_addr, xcr(20), &all, long);
    for round in 0..3u64 {
        let victim = 3 + 5 * round as usize;
        net.kill(victim);
        let receipt = net
            .pay(
                &alice,
                &recipient("nightly"),
                xcr(1),
                Amount::from_bits(1_000),
                11,
            )
            .expect("node 11 answers");
        assert!(
            matches!(
                receipt,
                NodeRpcResponse::FastPayReceipt { accepted: true, .. }
            ),
            "{receipt:?}"
        );
        let others = net.running();
        net.wait_for_sealed_epochs(&others, 3, long);
        net.restart(victim);
    }
    let agreed = net.wait_for_agreement(&all, long);
    assert_eq!(agreed.finalized_tx_count, 3);
    net.wait_for_sealed_epochs(&all, 2, long);
    net.wait_for_agreement(&all, long);
}

/// Proves CLAIM-NET-05: seven nodes that start a network at the same moment, as Mainnet's nodes
/// leave standby together, all end on one Epoch 0 and seal on together: every one of them
/// reaches Epoch 4 on the same state. Epoch 0 runs its full time before anyone seals it, a node
/// follows a peer's Epoch 0 only if it credits the work the node knows of, and a node left on
/// an Epoch 0 of its own moves to the chain its own committee signed. A node never moves to a
/// chain its committee did not sign (`attacks.rs`).
#[test]
fn seven_nodes_started_together_agree_on_one_epoch_0() {
    let mut config = Config::new("started-together", 7);
    config.founders = 7;
    let net = Testnet::start(config);
    let all = net.all();
    net.wait_for_epoch(&all, 4, WAIT);
    net.wait_for_agreement(&all, WAIT);
}

/// Twenty nodes started at the same moment end on one Epoch 0 too. Ignored while twenty nodes
/// on one machine cannot be relied on to keep sealing (the open weakness below); run nightly.
#[test]
#[ignore = "long: runs nightly; twenty nodes on one machine may stall"]
fn twenty_nodes_started_together_agree_on_one_epoch_0() {
    let mut config = Config::new("twenty-together", 20);
    config.founders = 20;
    let net = Testnet::start(config);
    let all = net.all();
    let long = Duration::from_secs(300);
    net.wait_for_epoch(&all, 4, long);
    net.wait_for_agreement(&all, long);
}

/// Open weakness CLAIM-NET-07, expected to fail until it is fixed: twenty nodes started the
/// usual way (three found the network, the rest join) keep sealing epoch after epoch. In a debug
/// build on a four-core machine they stall after a few epochs: every node finds each round's
/// proposal valid, yet no round gathers a quorum of votes before it times out.
#[test]
#[ignore = "open weakness: CLAIM-NET-07"]
fn open_weakness_twenty_nodes_keep_sealing() {
    let net = Testnet::start(Config::new("twenty-sealing", 20));
    let all = net.all();
    let long = Duration::from_secs(300);
    net.wait_for_epoch(&all, 16, long);
    net.wait_for_agreement(&all, long);
}
