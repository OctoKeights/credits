// SPDX-License-Identifier: Apache-2.0

//! TEMPORARY: the hand-written codecs of the offline, family, vault, legacy and node-update
//! messages, as they were before these messages became table lines, and a comparison of the
//! two. The old code must give the same bytes for every sample, and the same answer on
//! every corrupted and random input. This directory goes once the comparison has passed.

mod family_guardian;
mod node_update;
mod offline;
mod old_samples;
mod vault_and_legacy;

use std::collections::BTreeSet;
use std::fmt::Debug;

use super::{NodeRpcRequest, NodeRpcResponse, request_table, response_table};
use crate::wire_test_kit::{hex, mutations};
use xcr_contracts::wire::{SampleMode, Sampler};

const MODES: [SampleMode; 3] = [
    SampleMode::Smallest,
    SampleMode::Typical,
    SampleMode::Largest,
];

/// The request tags that were hand-written.
fn is_converted_request(tag: u8) -> bool {
    matches!(tag, 120..=123 | 130..=134 | 175 | 180..=192)
}

/// The response tags that were hand-written.
fn is_converted_response(tag: u8) -> bool {
    matches!(tag, 75 | 76 | 80 | 105 | 106 | 110..=113)
}

fn old_encode_request(req: &NodeRpcRequest) -> (Vec<u8>, usize) {
    use NodeRpcRequest as R;
    let mut out = Vec::new();
    let hint = match req {
        R::OpenOfflineAllowance { .. }
        | R::ClaimOfflinePayment { .. }
        | R::CloseOfflineAllowance { .. }
        | R::GetOfflineAllowances { .. }
        | R::ListOfflineAllowances { .. } => {
            offline::encode_request(req, &mut out);
            offline::request_size_hint(req)
        }
        R::RegisterGuardianKey(_)
        | R::GetGuardianKey { .. }
        | R::AdjustLimitedKey(_)
        | R::GetFamilyPocket { .. } => {
            family_guardian::encode_request(req, &mut out);
            family_guardian::request_size_hint(req)
        }
        R::SeedNodeReleaseChunk(_) | R::GetNodeUpdateStatus => {
            node_update::encode_request(req, &mut out);
            node_update::request_size_hint(req)
        }
        _ => {
            vault_and_legacy::encode_request(req, &mut out);
            vault_and_legacy::request_size_hint(req)
        }
    };
    (out, hint)
}

fn old_decode_request(bytes: &[u8]) -> Option<NodeRpcRequest> {
    let &tag = bytes.first()?;
    match tag {
        130..=134 => offline::decode_request(tag, bytes),
        120..=123 => family_guardian::decode_request(tag, bytes),
        175 | 180..=190 => vault_and_legacy::decode_request(tag, bytes),
        191..=192 => node_update::decode_request(tag, bytes),
        _ => panic!("tag {tag} was not hand-written"),
    }
}

fn old_encode_response(resp: &NodeRpcResponse) -> (Vec<u8>, usize) {
    use NodeRpcResponse as R;
    let mut out = Vec::new();
    let hint = match resp {
        R::OfflineAllowanceStates { .. } => {
            offline::encode_response(resp, &mut out);
            offline::response_size_hint(resp)
        }
        R::GuardianKeyRecord(_) | R::FamilyPocketRecord(_) => {
            family_guardian::encode_response(resp, &mut out);
            family_guardian::response_size_hint(resp)
        }
        R::NodeUpdateStatus(_) => {
            node_update::encode_response(resp, &mut out);
            node_update::response_size_hint(resp)
        }
        _ => {
            vault_and_legacy::encode_response(resp, &mut out);
            vault_and_legacy::response_size_hint(resp)
        }
    };
    (out, hint)
}

fn old_decode_response(bytes: &[u8]) -> Option<NodeRpcResponse> {
    let &tag = bytes.first()?;
    match tag {
        80 => offline::decode_response(tag, bytes),
        75 | 76 => family_guardian::decode_response(tag, bytes),
        105 | 106 | 110..=112 => vault_and_legacy::decode_response(tag, bytes),
        113 => node_update::decode_response(tag, bytes),
        _ => panic!("tag {tag} was not hand-written"),
    }
}

/// What one side of the comparison saw.
#[derive(Default)]
struct Tally {
    samples: usize,
    corrupted: usize,
    random: usize,
    random_accepted: usize,
    spliced: usize,
    spliced_accepted: usize,
    /// Messages whose old size hint was not their encoded length.
    inexact_old_hints: BTreeSet<String>,
}

/// Everything that turns one kind of message into bytes and back, old and new.
struct Side<'a, T> {
    old_encode: &'a dyn Fn(&T) -> (Vec<u8>, usize),
    old_decode: &'a dyn Fn(&[u8]) -> Option<T>,
    new_encode: &'a dyn Fn(&T) -> Vec<u8>,
    new_decode: &'a dyn Fn(&[u8]) -> Option<T>,
    new_size: &'a dyn Fn(&T) -> usize,
    /// Whether a tag was hand-written. An input whose tag was not (a corrupted tag byte) went
    /// to the table before as it does now, so there is nothing to compare and it is not
    /// counted.
    converted: fn(u8) -> bool,
}

impl<T: Debug + PartialEq> Side<'_, T> {
    /// Both decoders on one input. Gives the new answer, or nothing when the input's tag was
    /// never hand-written.
    fn both(&self, input: &[u8], what: &str) -> Option<Option<T>> {
        if !input.first().is_some_and(|tag| (self.converted)(*tag)) {
            assert!(input.is_empty() || !what.starts_with("random"));
            return None;
        }
        let old = (self.old_decode)(input);
        let new = (self.new_decode)(input);
        assert!(old == new, "decoders disagree on {what}: {old:?} / {new:?}");
        Some(new)
    }

    /// Same bytes, an exact new size, and the same answer on every corrupted copy.
    /// `valid` says the decoders must take the message back.
    fn compare_sample(&self, name: &str, sample: &T, valid: bool, tally: &mut Tally) -> Vec<u8> {
        let (old_bytes, old_hint) = (self.old_encode)(sample);
        let new_bytes = (self.new_encode)(sample);
        assert!(old_bytes == new_bytes, "bytes differ for {name}");
        assert_eq!((self.new_size)(sample), new_bytes.len(), "size of {name}");
        if old_hint != old_bytes.len() {
            let direction = if old_hint > old_bytes.len() {
                "over"
            } else {
                "under"
            };
            tally
                .inexact_old_hints
                .insert(format!("{} ({direction})", name.split(' ').next().unwrap()));
        }
        let new = self.both(&new_bytes, name).expect("a converted tag");
        if valid {
            assert!(new.as_ref() == Some(sample), "{name} does not round-trip");
        } else {
            assert!(new.as_ref() != Some(sample), "{name} was taken back whole");
        }
        tally.samples += 1;
        for m in mutations(&new_bytes) {
            tally.corrupted += usize::from(self.both(&m, name).is_some());
        }
        new_bytes
    }

    /// Random bodies after `tag`: lengths near those of real messages (`lengths`) as well as
    /// arbitrary ones, bytes biased toward small values so counts and flags are plausible.
    fn compare_random(&self, tag: u8, lengths: &[usize], rounds: usize, tally: &mut Tally) {
        let mut r = Sampler::new(0xC0DE_0000 + u64::from(tag), SampleMode::Typical);
        for _ in 0..rounds {
            let len = match r.next() % 4 {
                0 | 1 => (r.next() % 301) as usize,
                2 => {
                    let whole = lengths[r.next() as usize % lengths.len()];
                    (whole + (r.next() % 3) as usize).saturating_sub(2)
                }
                _ => (r.next() % 4097) as usize,
            };
            let mut input = Vec::with_capacity(len + 1);
            input.push(tag);
            for _ in 0..len {
                let b = r.next();
                input.push(if b % 3 == 0 {
                    (b >> 8) as u8
                } else {
                    ((b >> 8) % 4) as u8
                });
            }
            let new = self.both(&input, "random input").expect("a converted tag");
            tally.random += 1;
            tally.random_accepted += usize::from(new.is_some());
        }
    }

    /// A real message with a few of its bytes overwritten, cut out or doubled.
    fn compare_spliced(&self, tag: u8, originals: &[Vec<u8>], rounds: usize, tally: &mut Tally) {
        let mut r = Sampler::new(0x5EED_0000 + u64::from(tag), SampleMode::Typical);
        for _ in 0..rounds {
            let mut input = originals[r.next() as usize % originals.len()].clone();
            for _ in 0..1 + r.next() % 4 {
                let at = 1 + r.next() as usize % input.len();
                match r.next() % 6 {
                    0 if at < input.len() => {
                        input.remove(at);
                    }
                    1 => input.insert(at, (r.next() % 4) as u8),
                    2 if at < input.len() => input[at] = r.next() as u8,
                    _ if at < input.len() => input[at] = (r.next() % 4) as u8,
                    _ => {}
                }
            }
            let new = self
                .both(&input, "random spliced input")
                .expect("a converted tag");
            tally.spliced += 1;
            tally.spliced_accepted += usize::from(new.is_some());
        }
    }
}

fn new_request_bytes(req: &NodeRpcRequest) -> Vec<u8> {
    let mut out = Vec::new();
    request_table::encode_into(req, &mut out);
    out
}

fn new_response_bytes(resp: &NodeRpcResponse) -> Vec<u8> {
    let mut out = Vec::new();
    response_table::encode_into(resp, &mut out);
    out
}

fn report(kind: &str, tally: &Tally) {
    println!(
        "{kind}: {} samples, {} corrupted inputs, {} random inputs ({} accepted), \
         {} spliced inputs ({} accepted)",
        tally.samples,
        tally.corrupted,
        tally.random,
        tally.random_accepted,
        tally.spliced,
        tally.spliced_accepted,
    );
    println!(
        "{kind}: old size hint was not exact for {:?}",
        tally.inexact_old_hints
    );
}

const RANDOM_ROUNDS: usize = if cfg!(debug_assertions) {
    4_000
} else {
    400_000
};
const SPLICED_ROUNDS: usize = if cfg!(debug_assertions) {
    2_000
} else {
    200_000
};

#[test]
fn old_and_new_request_codecs_agree() {
    let side = Side {
        old_encode: &old_encode_request,
        old_decode: &old_decode_request,
        new_encode: &new_request_bytes,
        new_decode: &NodeRpcRequest::decode,
        new_size: &request_table::size_hint,
        converted: is_converted_request,
    };
    let mut tally = Tally::default();
    let mut originals: Vec<(u8, Vec<u8>)> = Vec::new();
    for mode in MODES {
        for (sample, (tag, name)) in request_table::samples(mode).iter().zip(request_table::TAGS) {
            if is_converted_request(*tag) {
                let name = format!("{name} {mode:?}");
                let bytes = side.compare_sample(&name, sample, true, &mut tally);
                if mode != SampleMode::Largest {
                    originals.push((*tag, bytes));
                }
            }
        }
    }
    for (name, sample, valid) in old_samples::edge_requests() {
        let bytes = side.compare_sample(name, &sample, valid, &mut tally);
        if valid && bytes.len() < 8 * 1024 {
            originals.push((bytes[0], bytes));
        }
    }
    let mut tags = 0;
    for tag in (0..=255u8).filter(|tag| is_converted_request(*tag)) {
        let of_tag: Vec<Vec<u8>> = originals
            .iter()
            .filter(|(t, _)| *t == tag)
            .map(|(_, bytes)| bytes.clone())
            .collect();
        let lengths: Vec<usize> = of_tag.iter().map(|bytes| bytes.len()).collect();
        let before = (tally.random_accepted, tally.spliced_accepted);
        side.compare_random(tag, &lengths, RANDOM_ROUNDS, &mut tally);
        side.compare_spliced(tag, &of_tag, SPLICED_ROUNDS, &mut tally);
        println!(
            "tag {tag}: {} random and {} spliced inputs accepted",
            tally.random_accepted - before.0,
            tally.spliced_accepted - before.1
        );
        tags += 1;
    }
    assert_eq!(tags, 23);
    report("requests", &tally);
}

#[test]
fn old_and_new_response_codecs_agree() {
    let side = Side {
        old_encode: &old_encode_response,
        old_decode: &old_decode_response,
        new_encode: &new_response_bytes,
        new_decode: &NodeRpcResponse::decode,
        new_size: &response_table::size_hint,
        converted: is_converted_response,
    };
    let mut tally = Tally::default();
    let mut originals: Vec<(u8, Vec<u8>)> = Vec::new();
    for mode in MODES {
        for (sample, (tag, name)) in response_table::samples(mode)
            .iter()
            .zip(response_table::TAGS)
        {
            if is_converted_response(*tag) {
                let name = format!("{name} {mode:?}");
                let bytes = side.compare_sample(&name, sample, true, &mut tally);
                if mode != SampleMode::Largest {
                    originals.push((*tag, bytes));
                }
            }
        }
    }
    for (name, sample, valid) in old_samples::edge_responses() {
        let bytes = side.compare_sample(name, &sample, valid, &mut tally);
        if valid && bytes.len() < 8 * 1024 {
            originals.push((bytes[0], bytes));
        }
    }
    let mut tags = 0;
    for tag in (0..=255u8).filter(|tag| is_converted_response(*tag)) {
        let of_tag: Vec<Vec<u8>> = originals
            .iter()
            .filter(|(t, _)| *t == tag)
            .map(|(_, bytes)| bytes.clone())
            .collect();
        let lengths: Vec<usize> = of_tag.iter().map(|bytes| bytes.len()).collect();
        let before = (tally.random_accepted, tally.spliced_accepted);
        side.compare_random(tag, &lengths, RANDOM_ROUNDS, &mut tally);
        side.compare_spliced(tag, &of_tag, SPLICED_ROUNDS, &mut tally);
        println!(
            "tag {tag}: {} random and {} spliced inputs accepted",
            tally.random_accepted - before.0,
            tally.spliced_accepted - before.1
        );
        tags += 1;
    }
    assert_eq!(tags, 9);
    report("responses", &tally);
}

/// The lines these messages add to `tests/vectors/rpc_wire.txt`, written here by the OLD
/// encoders, must be the lines the file holds.
#[test]
fn the_new_vector_lines_are_what_the_old_encoders_give() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/rpc_wire.txt");
    let pinned = std::fs::read_to_string(path).expect("read vectors");
    let pinned: BTreeSet<&str> = pinned.lines().collect();
    let line = |kind: &str, mode: SampleMode, name: &str, bytes: Vec<u8>| {
        format!(
            "{kind} {} {name} {} len={} sha256={}",
            bytes[0],
            format!("{mode:?}").to_lowercase(),
            bytes.len(),
            hex(&xcr_crypto::sha256(&bytes))
        )
    };
    let mut checked = 0;
    for mode in MODES {
        for (sample, (tag, name)) in request_table::samples(mode).iter().zip(request_table::TAGS) {
            if is_converted_request(*tag) {
                let want = line("request", mode, name, old_encode_request(sample).0);
                assert!(pinned.contains(want.as_str()), "not pinned: {want}");
                checked += 1;
            }
        }
        for (sample, (tag, name)) in response_table::samples(mode)
            .iter()
            .zip(response_table::TAGS)
        {
            if is_converted_response(*tag) {
                let want = line("response", mode, name, old_encode_response(sample).0);
                assert!(pinned.contains(want.as_str()), "not pinned: {want}");
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 3 * (23 + 9));
    println!("{checked} new vector lines match the old encoders");
}
