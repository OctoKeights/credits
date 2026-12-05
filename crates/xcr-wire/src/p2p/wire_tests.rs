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

//! Checks on the P2P tables: every message and sync item survives a round trip, its size is
//! exact, a corrupted one is refused or decodes to something that itself round-trips, and the
//! bytes of each match the pinned vectors.
//!
//! The tables replaced hand-written encoders and decoders. Before those were removed, this
//! file ran both side by side: the same bytes and sizes for every sample here, and the same
//! answer on 274,387 corrupted copies of them and on 3,660,000 random inputs.
//! `tests/vectors/p2p_wire.txt` was written by the old encoders.

use xcr_contracts::wire::{Codec, SampleMode, Sampler};

use super::fields::SealShares;
use super::*;
use crate::wire_test_kit::hex;
#[cfg(test)]
use crate::wire_test_kit::{
    XorShift, assert_never_panics, hostile_variants, length_bombs, mutations,
};

const MODES: [SampleMode; 3] = [
    SampleMode::Smallest,
    SampleMode::Typical,
    SampleMode::Largest,
];

fn label(mode: SampleMode) -> String {
    format!("{mode:?}").to_lowercase()
}

/// Messages the table does not sample: the two written by hand, and shapes worth pinning.
fn special_messages() -> Vec<(&'static str, P2pMessage)> {
    let hello = P2pMessage::Hello {
        chain_id_hash: hello_chain_id_hash("xcr-test", 3),
        protocol_version: 2,
        max_known_version: 3,
        build_number: 53,
        feature_bits: 0,
    };
    let genesis = |mode| P2pMessage::GenesisSeal {
        time_unix: 1_800_000_000,
        shares: SealShares.sample(&mut Sampler::new(44, mode)),
    };
    let relayed = P2pMessage::ReliableGossip {
        id: 9,
        payload: hello.encode(),
    };
    vec![
        ("Hello", hello),
        ("GenesisSeal.smallest", genesis(SampleMode::Smallest)),
        ("GenesisSeal.typical", genesis(SampleMode::Typical)),
        ("GenesisSeal.largest", genesis(SampleMode::Largest)),
        ("ReliableGossip.hello", relayed),
    ]
}

fn all_messages() -> Vec<(String, P2pMessage)> {
    let mut all = Vec::new();
    for mode in MODES {
        for (sample, (tag, name)) in message_table::samples(mode)
            .into_iter()
            .zip(message_table::TAGS)
        {
            all.push((format!("{tag} {name} {}", label(mode)), sample));
        }
    }
    for (name, sample) in special_messages() {
        all.push((format!("special {name}"), sample));
    }
    all
}

fn all_items() -> Vec<(String, SyncItem)> {
    let mut all = Vec::new();
    for mode in MODES {
        for (sample, (tag, name)) in sync_item_table::samples(mode)
            .into_iter()
            .zip(sync_item_table::TAGS)
        {
            all.push((format!("{tag} {name} {}", label(mode)), sample));
        }
    }
    for critical in [false, true] {
        all.push((
            format!("special Unrecognized critical={critical}"),
            SyncItem::Unrecognized {
                critical,
                body: vec![200, 1, 2, 3],
            },
        ));
    }
    all
}

#[test]
fn every_message_round_trips_and_survives_corruption() {
    let mut probed = 0usize;
    let all = all_messages();
    for (name, message) in &all {
        let bytes = message.encode();
        assert_eq!(bytes.len(), message.encoded_size_hint(), "size of {name}");
        assert_eq!(P2pMessage::decode(&bytes).as_ref(), Some(message), "{name}");
        for m in mutations(&bytes) {
            if let Some(accepted) = P2pMessage::decode(&m) {
                let again = accepted.encode_unchecked();
                assert_eq!(
                    P2pMessage::decode(&again),
                    Some(accepted),
                    "unstable: {name}"
                );
            }
            probed += 1;
        }
    }
    println!("{} messages, {probed} corrupted inputs probed", all.len());
    assert_eq!(message_table::TAGS.len(), 41);
}

#[test]
fn every_sync_item_round_trips_and_survives_corruption() {
    let mut probed = 0usize;
    let all = all_items();
    for (name, item) in &all {
        let mut framed = Vec::new();
        item.encode_framed(&mut framed);
        assert_eq!(framed.len(), item.framed_len(), "size of {name}");
        let mut pos = 0;
        assert_eq!(
            SyncItem::decode_framed(&framed, &mut pos).as_ref(),
            Some(item),
            "{name}"
        );
        assert_eq!(pos, framed.len(), "{name}");
        for m in mutations(&framed) {
            let mut pos = 0;
            if let Some(accepted) = SyncItem::decode_framed(&m, &mut pos) {
                let mut again = Vec::new();
                accepted.encode_framed(&mut again);
                assert_eq!(
                    SyncItem::decode_framed(&again, &mut 0),
                    Some(accepted),
                    "unstable: {name}"
                );
            }
            probed += 1;
        }
    }
    println!("{} items, {probed} corrupted inputs probed", all.len());
    assert_eq!(sync_item_table::TAGS.len(), 15);
}

/// One line per sample: what it is, how long it is and the SHA-256 of its bytes.
pub(super) fn vector_lines() -> String {
    let mut out = String::new();
    let mut line = |kind: &str, name: &str, bytes: &[u8]| {
        let digest = hex(&xcr_crypto::sha256(bytes));
        out.push_str(&format!(
            "{kind} {name} len={} sha256={digest}",
            bytes.len()
        ));
        if bytes.len() <= 96 {
            out.push_str(&format!(" hex={}", hex(bytes)));
        }
        out.push('\n');
    };
    for (name, message) in all_messages() {
        line("message", &name, &message.encode());
    }
    for (name, item) in all_items() {
        let mut framed = Vec::new();
        item.encode_framed(&mut framed);
        line("item", &name, &framed);
    }
    out
}

/// This build's peer-message bytes against the pins compiled into it.
#[allow(dead_code)]
pub(super) fn check_pinned_vectors() -> Result<usize, String> {
    crate::release_suite::pinned_matches(
        "p2p",
        &vector_lines(),
        include_str!("../../tests/vectors/p2p_wire.txt"),
    )
}

/// The bytes of every P2P message and framed sync item are pinned in
/// `tests/vectors/p2p_wire.txt`, which the hand-written encoders wrote before the tables
/// replaced them. A line may only change together with a deliberate, announced change to the
/// wire format; to record one, run this test with `XCR_BLESS_VECTORS=1` and commit the file.
/// New messages add lines.
#[test]
fn wire_bytes_match_the_pinned_vectors() {
    let actual = vector_lines();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/p2p_wire.txt");
    if std::env::var_os("XCR_BLESS_VECTORS").is_some() {
        std::fs::write(path, &actual).expect("write vectors");
    }
    let pinned = std::fs::read_to_string(path)
        .expect("read vectors")
        .replace("\r\n", "\n");
    for (want, got) in pinned.lines().zip(actual.lines()) {
        assert_eq!(want, got, "the bytes of a P2P message changed");
    }
    assert_eq!(
        pinned.lines().count(),
        actual.lines().count(),
        "a vector was added or removed"
    );
}

/// Hostile-input rounds for a sample of `len` bytes: many for short ones, fewer for the
/// multi-kilobyte ones so the test stays quick.
fn rounds_for(len: usize) -> usize {
    match len {
        0..=4_096 => 600,
        4_097..=65_536 => 120,
        _ => 24,
    }
}

/// Every P2P message decoder, fed random bytes, truncations, changed bytes and huge declared
/// lengths derived from every sample, returns `None` or a message; none of them panics.
#[test]
fn hostile_p2p_messages_never_panic() {
    let mut rng = XorShift::new(0x5032_5000_0001);
    let mut tried = 0;
    for (name, message) in all_messages() {
        let valid = message.encode();
        // The same corruption one layer down, inside a relayed gossip envelope.
        let relayed = P2pMessage::ReliableGossip {
            id: 7,
            payload: valid.clone(),
        }
        .encode();
        let inputs = hostile_variants(&mut rng, &valid, rounds_for(valid.len()))
            .chain(length_bombs(&valid))
            .chain(hostile_variants(&mut rng, &relayed, 16));
        tried += assert_never_panics(&name, inputs, P2pMessage::decode);
    }
    // Random bytes behind every tag, known or not.
    let random = (0..60_000).map(|i| {
        let mut m = rng.bytes_between(0, 1_500);
        if let Some(first) = m.first_mut() {
            *first = i as u8;
        }
        m
    });
    tried += assert_never_panics("random P2P bytes", random, P2pMessage::decode);
    println!("{tried} hostile P2P inputs decoded without a panic");
}

#[test]
fn hostile_sync_items_never_panic() {
    let mut rng = XorShift::new(0x5359_4e43_0002);
    let mut tried = 0;
    let decode = |bytes: &[u8]| {
        // A page is a run of frames; keep reading until one is refused.
        let mut pos = 0;
        let mut items = 0;
        while pos < bytes.len() && SyncItem::decode_framed(bytes, &mut pos).is_some() {
            items += 1;
        }
        items
    };
    for (name, item) in all_items() {
        let mut framed = Vec::new();
        item.encode_framed(&mut framed);
        // Two frames back to back, so a bad length runs into the next frame.
        let mut twice = framed.clone();
        twice.extend_from_slice(&framed);
        let inputs = hostile_variants(&mut rng, &framed, rounds_for(framed.len()))
            .chain(length_bombs(&framed))
            .chain(hostile_variants(&mut rng, &twice, 32));
        tried += assert_never_panics(&name, inputs, decode);
        let mut unframed = Vec::new();
        item.encode_into(&mut unframed);
        let inputs = hostile_variants(&mut rng, &unframed, rounds_for(unframed.len()) / 4)
            .chain(length_bombs(&unframed));
        tried += assert_never_panics(&name, inputs, |b| SyncItem::decode_from(b, &mut 0));
    }
    let random = (0..40_000).map(|_| rng.bytes_between(0, 1_200));
    tried += assert_never_panics("random sync pages", random, decode);
    println!("{tried} hostile sync inputs decoded without a panic");
}

/// The unencrypted handshake flights are the first bytes a stranger can send.
#[test]
fn hostile_handshake_flights_never_panic() {
    use xcr_crypto::{InitiatorHandshake, PeerIdentity, ResponderHandshake, handshake_network_id};
    let alice = PeerIdentity::from_seed([0xa1; 32]);
    let bob = PeerIdentity::from_seed([0xb0; 32]);
    let net = handshake_network_id("xcr-hostile-test", 1);
    let (mut state, init) = InitiatorHandshake::start(&alice, &net, &[3; 32]);
    let (_, resp) = ResponderHandshake::accept(&bob, &net, &init, &[4; 32]).expect("flight 2");
    let auth = state.answer(&alice, &resp).expect("flight 3");
    let flights = [
        P2pHandshakePacket::Init {
            cookie: [0x5c; 8],
            init,
        },
        P2pHandshakePacket::Resp(resp),
        P2pHandshakePacket::InitiatorAuth(auth.clone()),
        P2pHandshakePacket::ResponderAuth(auth),
        P2pHandshakePacket::HolePunchProbe {
            sender: alice.address(),
        },
    ];
    let mut rng = XorShift::new(0x4853_4b00_0003);
    let mut tried = 0;
    for flight in &flights {
        let valid = flight.encode();
        assert_eq!(P2pHandshakePacket::decode(&valid).as_ref(), Some(flight));
        let inputs = hostile_variants(&mut rng, &valid, 1_500)
            .chain(length_bombs(&valid))
            .chain(mutations(&valid));
        tried += assert_never_panics("handshake flight", inputs, P2pHandshakePacket::decode);
    }
    let random = (0..20_000).map(|i| {
        let mut m = rng.bytes_between(0, 4_000);
        if let Some(first) = m.first_mut() {
            *first = (i % 9) as u8;
        }
        m
    });
    tried += assert_never_panics("random handshake bytes", random, P2pHandshakePacket::decode);
    println!("{tried} hostile handshake inputs decoded without a panic");
}
