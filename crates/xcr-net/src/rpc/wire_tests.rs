// SPDX-License-Identifier: Apache-2.0

//! Checks on the message tables: every message survives a round trip, its size is exact, a
//! corrupted message is refused or decodes to something that itself round-trips, and the bytes
//! of every message match the pinned vectors.
//!
//! The tables replaced hand-written encoders and decoders. Before those were removed, this
//! file ran both side by side on the same samples and on about 470,000 corrupted inputs and
//! required identical results; `tests/vectors/rpc_wire.txt` was written by the old encoders.

use std::fmt::Debug;
use std::net::SocketAddr;

use xcr_types::{Address, Amount, EpochId, Hash32, Transaction, TransactionKind};

use super::wire::MAX_PEERS_IN_REPLY;
use super::{NodeRpcRequest, NodeRpcResponse, request_table, response_table};
use xcr_contracts::wire::SampleMode;

const MODES: [SampleMode; 3] = [
    SampleMode::Smallest,
    SampleMode::Typical,
    SampleMode::Largest,
];

/// Corrupted copies of `bytes`: truncations, one extra byte, and single-byte changes. Short
/// messages are probed at every position; long ones at their start, their end and evenly
/// spaced positions between, so a multi-megabyte sample stays quick.
fn mutations(bytes: &[u8]) -> Vec<Vec<u8>> {
    let len = bytes.len();
    let (head, spread, values): (usize, usize, &[u8]) = if len <= 8 * 1024 {
        (400, 200, &[0, 1, 2, 0x7f, 0xff])
    } else if len <= 256 * 1024 {
        (96, 48, &[0, 0xff])
    } else {
        (24, 12, &[0xff])
    };
    let mut positions: Vec<usize> = (0..len.min(head)).collect();
    positions.extend((head..len).step_by((len / spread).max(1)));
    positions.extend(len.saturating_sub(12)..len);
    let mut out = Vec::new();
    for &i in &positions {
        out.push(bytes[..i].to_vec());
        for &value in values
            .iter()
            .chain(&[bytes[i] ^ 0x80, bytes[i].wrapping_add(1)])
        {
            if value != bytes[i] {
                let mut m = bytes.to_vec();
                m[i] = value;
                out.push(m);
            }
        }
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    out.push(longer);
    out
}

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
    assert_eq!(request_table::TAGS.len(), 77);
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// One line per sampled message: what it is, how long it is and the SHA-256 of its bytes.
fn vector_lines() -> String {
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
