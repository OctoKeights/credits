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

#![cfg_attr(not(test), allow(dead_code))]

//! Checks on the message tables: every message survives a round trip, its size is exact, a
//! corrupted message is refused or decodes to something that itself round-trips, and the bytes
//! of every message match the pinned vectors.
//!
//! The tables replaced hand-written encoders and decoders. Before those were removed, this
//! file ran both side by side on the same samples and on about 470,000 corrupted inputs and
//! required identical results; `tests/vectors/rpc_wire.txt` was written by the old encoders.
//!
//! The offline allowance, guardian key, Family Pocket, vault, legacy split, cookie, genesis
//! header and node-update messages (request tags 120-123, 130-134, 175 and 180-192; response
//! tags 75, 76, 80, 105, 106 and 110-113) stayed hand-written for longer. They became table
//! lines the same way: with both codecs side by side, the same bytes and an exact size for
//! 227 messages (the table's samples and hand-built ones at and past every limit), and the
//! same answer on 331,342 corrupted copies of them, on 12,800,000 random inputs (403,960 of
//! them accepted) and on 6,400,000 real messages with a few bytes overwritten, removed or
//! inserted (2,777,344 accepted). Their 96 vector lines were recomputed with the old encoders.

use std::fmt::Debug;
use std::net::SocketAddr;

use xcr_types::{Address, Amount, EpochId, Hash32, Transaction, TransactionKind};

use super::wire::MAX_PEERS_IN_REPLY;
use super::{NodeRpcRequest, NodeRpcResponse, request_table, response_table};
#[cfg(test)]
use crate::wire_test_kit::{XorShift, assert_never_panics, hostile_variants, length_bombs};
use crate::wire_test_kit::{hex, mutations};
use xcr_contracts::wire::SampleMode;

const MODES: [SampleMode; 3] = [
    SampleMode::Smallest,
    SampleMode::Typical,
    SampleMode::Largest,
];

fn check<T: Debug + PartialEq>(
    samples: Vec<T>,
    encode: impl Fn(&T) -> Vec<u8>,
    decode: impl Fn(&[u8]) -> Option<T>,
    size: Option<&dyn Fn(&T) -> usize>,
) -> usize {
    let mut probed = 0;
    for sample in &samples {
        let bytes = encode(sample);
        if let Some(size) = size {
            assert_eq!(size(sample), bytes.len(), "size differs for {sample:?}");
        }
        assert_eq!(
            decode(&bytes).as_ref(),
            Some(sample),
            "round trip: {sample:?}"
        );
        for m in mutations(&bytes) {
            if let Some(accepted) = decode(&m) {
                let again = encode(&accepted);
                assert_eq!(decode(&again), Some(accepted), "unstable decode");
            }
            probed += 1;
        }
    }
    probed
}

fn special_requests() -> Vec<NodeRpcRequest> {
    let fast_pay = |nullifier: Option<Hash32>, sig_len: usize, proof_len: usize| {
        NodeRpcRequest::SubmitBulletproofFastPay {
            tx: Transaction {
                id: Hash32::from_bytes([1; 32]),
                kind: TransactionKind::FastTransfer {
                    from: Address::from_bytes([2; 32]),
                    to_stealth: Address::from_bytes([3; 32]),
                    stealth_view_tag: 9,
                    amount: Amount::from_bits(77),
                    fee: Amount::from_bits(5),
                    nonce: 11,
                    commitment: Hash32::from_bytes([4; 32]),
                    innocence_nullifier: nullifier,
                },
                signature_bytes: vec![6; sig_len],
            },
            value_commitment: [7; 32],
            bulletproof_672: vec![8; proof_len],
        }
    };
    let wrap = |inner: NodeRpcRequest| NodeRpcRequest::WithAdminToken {
        token: [5; 32],
        inner: Box::new(inner),
    };
    vec![
        fast_pay(None, 0, 0),
        fast_pay(Some(Hash32::from_bytes([9; 32])), 65, 672),
        fast_pay(Some(Hash32::from_bytes([9; 32])), 65_535, 65_535),
        wrap(NodeRpcRequest::GetStatus),
        wrap(NodeRpcRequest::ShutdownDaemon),
        wrap(NodeRpcRequest::GetPocket {
            address: Address::from_bytes([2; 32]),
        }),
    ]
}

fn special_responses() -> Vec<NodeRpcResponse> {
    let telemetry = |peers_seen_24h| NodeRpcResponse::NetworkTelemetry {
        epoch: EpochId(7),
        circulating_supply: Amount::from_bits(1_000),
        total_burned: Amount::from_bits(10),
        finalized_tx_count: 99,
        state_root: Hash32::from_bytes([1; 32]),
        validator_address: Address::from_bytes([2; 32]),
        connected_peers: 5,
        active_miners: 3,
        peers_seen_24h,
    };
    let v4 = SocketAddr::from(([10, 0, 0, 1], 4000));
    let v6 = SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 4001));
    vec![
        telemetry(5),
        telemetry(40),
        NodeRpcResponse::Peers { peers: vec![] },
        NodeRpcResponse::Peers {
            peers: vec![v4, v6, v4],
        },
        NodeRpcResponse::Peers {
            peers: vec![v6; MAX_PEERS_IN_REPLY],
        },
    ]
}

#[test]
fn every_request_round_trips_and_survives_corruption() {
    let (mut messages, mut compared) = (0, 0);
    for mode in MODES {
        let samples = request_table::samples(mode);
        messages += samples.len();
        compared += check(
            samples,
            NodeRpcRequest::encode,
            NodeRpcRequest::decode,
            Some(&request_table::size_hint),
        );
    }
    let special = special_requests();
    messages += special.len();
    compared += check(
        special,
        NodeRpcRequest::encode,
        NodeRpcRequest::decode,
        None,
    );
    println!("{messages} request samples, {compared} corrupted inputs probed");
    assert_eq!(request_table::TAGS.len(), 120);
}

#[test]
fn every_response_round_trips_and_survives_corruption() {
    let (mut messages, mut compared) = (0, 0);
    for mode in MODES {
        let samples = response_table::samples(mode);
        messages += samples.len();
        compared += check(
            samples,
            NodeRpcResponse::encode,
            NodeRpcResponse::decode,
            Some(&response_table::size_hint),
        );
    }
    let special = special_responses();
    messages += special.len();
    compared += check(
        special,
        NodeRpcResponse::encode,
        NodeRpcResponse::decode,
        None,
    );
    println!("{messages} response samples, {compared} corrupted inputs probed");

    // A telemetry reply from an older node has no 24-hour peer count; it reads as the
    // connected count.
    let mut old_node = special_responses()[0].encode();
    old_node.truncate(old_node.len() - 4);
    assert_eq!(
        NodeRpcResponse::decode(&old_node),
        Some(special_responses()[0].clone())
    );

    // A peer list longer than the maximum is cut when sent.
    let too_many = NodeRpcResponse::Peers {
        peers: vec![SocketAddr::from(([10, 0, 0, 1], 1)); MAX_PEERS_IN_REPLY + 5],
    };
    let mut sent = Vec::new();
    too_many.encode_into(&mut sent);
    let Some(NodeRpcResponse::Peers { peers }) = NodeRpcResponse::decode(&sent) else {
        panic!("peer list did not decode");
    };
    assert_eq!(peers.len(), MAX_PEERS_IN_REPLY);
}

/// One line per sampled message: what it is, how long it is and the SHA-256 of its bytes.
pub(super) fn vector_lines() -> String {
    let mut out = String::new();
    let mut line = |kind: &str, mode: &str, name: &str, bytes: Vec<u8>| {
        let digest = hex(&xcr_crypto::sha256(&bytes));
        let tag = bytes[0];
        out.push_str(&format!(
            "{kind} {tag} {name} {mode} len={} sha256={digest}\n",
            bytes.len()
        ));
    };
    for mode in MODES {
        let label = format!("{mode:?}").to_lowercase();
        for (sample, (_, name)) in request_table::samples(mode).iter().zip(request_table::TAGS) {
            line("request", &label, name, sample.encode());
        }
        for (sample, (_, name)) in response_table::samples(mode)
            .iter()
            .zip(response_table::TAGS)
        {
            line("response", &label, name, sample.encode());
        }
    }
    for (i, sample) in special_requests().iter().enumerate() {
        line("request", "special", &format!("case{i}"), sample.encode());
    }
    for (i, sample) in special_responses().iter().enumerate() {
        line("response", "special", &format!("case{i}"), sample.encode());
    }
    out
}

/// This build's RPC bytes against the pins compiled into it.
#[allow(dead_code)]
pub(super) fn check_pinned_vectors() -> Result<usize, String> {
    crate::release_suite::pinned_matches(
        "rpc",
        &vector_lines(),
        include_str!("../../tests/vectors/rpc_wire.txt"),
    )
}

/// The bytes of every table message are pinned in `tests/vectors/rpc_wire.txt`. A line may only
/// change together with a deliberate, announced change to the wire format; to record one, run
/// this test with `XCR_BLESS_VECTORS=1` and commit the file. New messages add lines.
#[test]
fn wire_bytes_match_the_pinned_vectors() {
    let actual = vector_lines();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/rpc_wire.txt");
    if std::env::var_os("XCR_BLESS_VECTORS").is_some() {
        std::fs::write(path, &actual).expect("write vectors");
    }
    let pinned = std::fs::read_to_string(path)
        .expect("read vectors")
        .replace("\r\n", "\n");
    for (want, got) in pinned.lines().zip(actual.lines()) {
        assert_eq!(want, got, "the bytes of an RPC message changed");
    }
    assert_eq!(
        pinned.lines().count(),
        actual.lines().count(),
        "a vector was added or removed"
    );
}

fn rounds_for(len: usize) -> usize {
    match len {
        0..=4_096 => 400,
        4_097..=65_536 => 80,
        _ => 16,
    }
}

/// Every request a client can send, and every reply a node can send back, as hostile bytes:
/// random, cut short, changed, with huge declared lengths. The decoder returns `None` or a
/// message; it never panics.
#[test]
fn hostile_rpc_messages_never_panic() {
    let mut rng = XorShift::new(0x5250_4300_0004);
    let (mut requests, mut responses) = (special_requests(), special_responses());
    for mode in MODES {
        requests.extend(request_table::samples(mode));
        responses.extend(response_table::samples(mode));
    }
    let mut tried = 0;
    for request in &requests {
        let valid = request.encode();
        let inputs =
            hostile_variants(&mut rng, &valid, rounds_for(valid.len())).chain(length_bombs(&valid));
        tried += assert_never_panics(
            &format!("request tag {}", valid[0]),
            inputs,
            NodeRpcRequest::decode,
        );
    }
    for response in &responses {
        let valid = response.encode();
        let inputs =
            hostile_variants(&mut rng, &valid, rounds_for(valid.len())).chain(length_bombs(&valid));
        tried += assert_never_panics(
            &format!("response tag {}", valid[0]),
            inputs,
            NodeRpcResponse::decode,
        );
    }
    for tag in 0..=255u8 {
        let random = (0..200).map(|_| {
            let mut m = rng.bytes_between(0, 2_000);
            m.insert(0, tag);
            m
        });
        let random: Vec<_> = random.collect();
        tried += assert_never_panics("random request", random.clone(), NodeRpcRequest::decode);
        tried += assert_never_panics("random response", random, NodeRpcResponse::decode);
    }
    println!("{tried} hostile RPC inputs decoded without a panic");
}
