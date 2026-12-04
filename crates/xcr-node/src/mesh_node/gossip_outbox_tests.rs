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
fn unacknowledged_gossip_is_resent_until_acked_or_given_up() {
    let a: SocketAddr = "127.0.0.1:7001".parse().unwrap();
    let b: SocketAddr = "127.0.0.1:7002".parse().unwrap();
    let t0 = Instant::now();
    let mut out = GossipOutbox::new(100);
    let payload = Arc::new(vec![20, 1, 2, 3]);
    let ida = out.track(a, Arc::clone(&payload), t0);
    let idb = out.track(b, Arc::clone(&payload), t0);
    assert_ne!(ida, idb);
    assert!(out.due(t0).is_empty(), "nothing is due straight away");

    // B acknowledges; only A's copy is sent again.
    out.acked(b, idb);
    let again = out.due(t0 + GOSSIP_RETRY);
    assert_eq!(again.len(), 1);
    assert!(matches!(
        &again[0],
        (peer, P2pMessage::ReliableGossip { id, payload: p }) if *peer == a && *id == ida && p == &*payload
    ));

    // A never answers: it is retried until its attempts run out, then dropped.
    let mut t = t0 + GOSSIP_RETRY;
    let mut sends = 1 + again.len();
    for _ in 0..10 {
        t += GOSSIP_RETRY;
        sends += out.due(t).len();
    }
    assert_eq!(sends, usize::from(GOSSIP_ATTEMPTS));
    assert!(out.pending.is_empty());
}

#[test]
fn duplicates_are_delivered_once() {
    let a: SocketAddr = "127.0.0.1:7001".parse().unwrap();
    let b: SocketAddr = "127.0.0.1:7002".parse().unwrap();
    let mut out = GossipOutbox::new(1);
    assert!(out.first_delivery(a, 5));
    assert!(!out.first_delivery(a, 5), "a retransmission is dropped");
    assert!(out.first_delivery(b, 5), "ids are per sender");
    for id in 0..SEEN_GOSSIP as u64 + 10 {
        out.first_delivery(a, 1_000 + id);
    }
    assert!(
        out.seen.len() <= SEEN_GOSSIP,
        "the memory of ids is bounded"
    );
}

#[test]
fn reliable_gossip_round_trips_and_refuses_nesting() {
    let inner = P2pMessage::GossipAck { id: 3 }.encode();
    let wrapped = P2pMessage::ReliableGossip {
        id: 9,
        payload: inner,
    };
    assert_eq!(P2pMessage::decode(&wrapped.encode()), None);
    let ok = P2pMessage::ReliableGossip {
        id: 9,
        payload: P2pMessage::RequestStealthAddress {
            id: Hash32::from_bytes([4; 32]),
        }
        .encode(),
    };
    assert_eq!(P2pMessage::decode(&ok.encode()), Some(ok));
}
