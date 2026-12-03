// SPDX-License-Identifier: Apache-2.0

//! Proof that the message tables produce the same bytes, and accept and refuse the same
//! inputs, as the hand-written encoders and decoders they replace.

use std::fmt::Debug;
use std::net::SocketAddr;

use xcr_types::{Address, Amount, EpochId, Hash32, Transaction, TransactionKind};

use super::codec::SampleMode;
use super::wire::MAX_PEERS_IN_REPLY;
use super::{NodeRpcRequest, NodeRpcResponse, request_table, response_table};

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
        for &value in values.iter().chain(&[bytes[i] ^ 0x80, bytes[i].wrapping_add(1)]) {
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
    old_encode: impl Fn(&T, &mut Vec<u8>),
    old_decode: impl Fn(&[u8]) -> Option<T>,
    new_encode: impl Fn(&T, &mut Vec<u8>),
    new_decode: impl Fn(&[u8]) -> Option<T>,
    new_size: Option<&dyn Fn(&T) -> usize>,
) -> usize {
    let mut compared = 0;
    for sample in &samples {
        let (mut old, mut new) = (Vec::new(), Vec::new());
        old_encode(sample, &mut old);
        new_encode(sample, &mut new);
        assert_eq!(old, new, "bytes differ for {sample:?}");
        if let Some(size) = new_size {
            assert_eq!(size(sample), new.len(), "size differs for {sample:?}");
        }
        assert_eq!(old_decode(&old).as_ref(), Some(sample), "old decoder: {sample:?}");
        assert_eq!(new_decode(&new).as_ref(), Some(sample), "new decoder: {sample:?}");
        for m in mutations(&new) {
            assert_eq!(
                old_decode(&m),
                new_decode(&m),
                "decoders disagree on a corrupted {:?} message of {} bytes",
                new.first(),
                m.len()
            );
            compared += 1;
        }
    }
    compared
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
fn request_table_matches_the_hand_written_codec() {
    let (mut messages, mut compared) = (0, 0);
    for mode in MODES {
        let samples = request_table::samples(mode);
        messages += samples.len();
        compared += check(
            samples,
            NodeRpcRequest::encode_into,
            NodeRpcRequest::decode,
            request_table::encode_into,
            request_table::decode,
            Some(&request_table::size_hint),
        );
    }
    let special = special_requests();
    messages += special.len();
    compared += check(
        special,
        NodeRpcRequest::encode_into,
        NodeRpcRequest::decode,
        request_table::encode_into,
        request_table::decode,
        None,
    );
    println!("{messages} request samples, {compared} corrupted inputs compared");
    assert_eq!(request_table::TAGS.len(), 77);
}

#[test]
fn response_table_matches_the_hand_written_codec() {
    let (mut messages, mut compared) = (0, 0);
    for mode in MODES {
        let samples = response_table::samples(mode);
        messages += samples.len();
        compared += check(
            samples,
            NodeRpcResponse::encode_into,
            NodeRpcResponse::decode,
            response_table::encode_into,
            response_table::decode,
            Some(&response_table::size_hint),
        );
    }
    let special = special_responses();
    messages += special.len();
    compared += check(
        special,
        NodeRpcResponse::encode_into,
        NodeRpcResponse::decode,
        response_table::encode_into,
        response_table::decode,
        None,
    );
    println!("{messages} response samples, {compared} corrupted inputs compared");

    // A telemetry reply from an older node has no 24-hour peer count.
    let mut old_node = Vec::new();
    response_table::encode_into(&special_responses()[0], &mut old_node);
    old_node.truncate(old_node.len() - 4);
    assert_eq!(
        response_table::decode(&old_node),
        NodeRpcResponse::decode(&old_node)
    );
    assert!(response_table::decode(&old_node).is_some());

    // A peer list longer than the maximum is cut when sent, in both encoders.
    let too_many = NodeRpcResponse::Peers {
        peers: vec![SocketAddr::from(([10, 0, 0, 1], 1)); MAX_PEERS_IN_REPLY + 5],
    };
    let (mut old, mut new) = (Vec::new(), Vec::new());
    too_many.encode_into(&mut old);
    response_table::encode_into(&too_many, &mut new);
    assert_eq!(old, new);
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
        for (sample, (_, name)) in response_table::samples(mode).iter().zip(response_table::TAGS) {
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
