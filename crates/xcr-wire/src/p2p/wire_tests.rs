// SPDX-License-Identifier: Apache-2.0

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
use crate::wire_test_kit::{hex, mutations};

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
    assert_eq!(message_table::TAGS.len(), 33);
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
    assert_eq!(sync_item_table::TAGS.len(), 12);
}

/// One line per sample: what it is, how long it is and the SHA-256 of its bytes.
fn vector_lines() -> String {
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
