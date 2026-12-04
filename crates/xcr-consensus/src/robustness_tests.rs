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

//! The decoders of consensus messages that arrive from peers (seal proposals, votes and
//! certificates, batch-vote certificates and their proofs, Bitcoin genesis headers) and the
//! safety state read back at start, fed hostile bytes: random, cut short, changed, and with
//! huge declared lengths. Each returns `None` or a value; none panics.

use std::panic::{AssertUnwindSafe, catch_unwind};

use xcr_types::{Address, EpochId, Hash32};

use crate::{
    BatchVote, BitcoinGenesisChainProof, InclusionProof, QuorumCertificate, SealCertificate,
    SealPrecommit, SealProposal, SealSafetyState, SealVote, SealVoteKind,
    bitcoin_next_work_required, compact_from_bitcoin_target, expand_bitcoin_compact_target,
};

/// xorshift64*: deterministic, so a failure can be found again.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Hostile copies of `valid`: cut short, bytes changed, a field set to a huge value, a run
/// removed, bytes inserted, or random bytes; and every 2 and 4-byte window set to all ones.
fn hostile(rng: &mut XorShift, valid: &[u8], rounds: usize) -> Vec<Vec<u8>> {
    let len = valid.len();
    let mut out = Vec::new();
    for _ in 0..rounds {
        let mut m = valid.to_vec();
        match rng.below(6) {
            0 => m.truncate(rng.below(len + 1)),
            1 => {
                for _ in 0..=rng.below(4) {
                    let i = rng.below(len);
                    if let Some(b) = m.get_mut(i) {
                        *b = rng.next() as u8;
                    }
                }
            }
            2 if len >= 4 => {
                let i = rng.below(len - 3);
                m[i..i + 4].copy_from_slice(&[0xff; 4]);
            }
            3 if len > 0 => {
                let i = rng.below(len);
                let n = 1 + rng.below((len - i).min(64));
                m.drain(i..i + n);
            }
            4 => {
                let i = rng.below(len + 1);
                let n = 1 + rng.below(64);
                let extra = rng.bytes(n);
                m.splice(i..i, extra);
            }
            _ => {
                let n = rng.below(len.max(64) + 1);
                m = rng.bytes(n);
            }
        }
        out.push(m);
    }
    for width in [2, 4] {
        for i in 0..len.saturating_sub(width - 1) {
            let mut m = valid.to_vec();
            m[i..i + width].fill(0xff);
            out.push(m);
        }
    }
    out
}

fn assert_never_panics<T>(what: &str, inputs: Vec<Vec<u8>>, decode: impl Fn(&[u8]) -> T) {
    for input in inputs {
        let hex: String = input.iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            catch_unwind(AssertUnwindSafe(|| drop(decode(&input)))).is_ok(),
            "{what} panicked on {hex}"
        );
    }
}

fn decode_all<T>(decode: impl Fn(&[u8], &mut usize) -> Option<T>) -> impl Fn(&[u8]) -> Option<T> {
    move |bytes| {
        let mut pos = 0;
        let value = decode(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(value)
    }
}

fn id(b: u8) -> Hash32 {
    Hash32::from_bytes([b; 32])
}

#[test]
fn hostile_seal_messages_never_panic() {
    let mut rng = XorShift(0x5345_414c_0001);
    let proposal = SealProposal {
        epoch: EpochId(9),
        round: 2,
        valid_round: Some(1),
        seal_id: id(1),
        proposer: Address::from_bytes([2; 32]),
        signature: vec![3; 65],
    };
    let vote = |seal_id| SealVote {
        epoch: EpochId(9),
        round: 2,
        kind: SealVoteKind::Precommit,
        seal_id,
        state_root: id(6),
        validator: Address::from_bytes([4; 32]),
        signature: vec![5; 65],
    };
    let certificate = SealCertificate {
        epoch: EpochId(9),
        round: 2,
        seal_id: id(1),
        precommits: (0..4)
            .map(|i| SealPrecommit {
                validator: Address::from_bytes([i; 32]),
                state_root: id(i),
                signature: vec![i; 65],
            })
            .collect(),
    };
    let mut state = SealSafetyState {
        epoch: EpochId(9),
        locked: Some((2, id(1))),
        ..SealSafetyState::default()
    };
    state.signed.insert((1, SealVoteKind::Prevote), None);
    state
        .signed
        .insert((2, SealVoteKind::Precommit), Some(id(1)));

    let mut bytes = Vec::new();
    proposal.encode_into(&mut bytes);
    let decode = decode_all(SealProposal::decode_from);
    assert_eq!(decode(&bytes), Some(proposal));
    assert_never_panics("seal proposal", hostile(&mut rng, &bytes, 5_000), decode);

    for v in [vote(None), vote(Some(id(7)))] {
        let mut bytes = Vec::new();
        v.encode_into(&mut bytes);
        let decode = decode_all(SealVote::decode_from);
        assert_eq!(decode(&bytes), Some(v));
        assert_never_panics("seal vote", hostile(&mut rng, &bytes, 5_000), decode);
    }

    let mut bytes = Vec::new();
    certificate.encode_into(&mut bytes);
    let decode = decode_all(SealCertificate::decode_from);
    assert_eq!(decode(&bytes), Some(certificate));
    assert_never_panics("seal certificate", hostile(&mut rng, &bytes, 5_000), decode);

    let bytes = state.encode();
    assert_eq!(SealSafetyState::decode(&bytes), Some(state));
    assert_never_panics(
        "safety state",
        hostile(&mut rng, &bytes, 5_000),
        SealSafetyState::decode,
    );
}

#[test]
fn hostile_vote_certificates_never_panic() {
    let mut rng = XorShift(0x5643_4552_0002);
    let proof = InclusionProof {
        leaf_count: 5,
        index: 4,
        siblings: vec![id(1), id(2)],
    };
    let certificate = QuorumCertificate {
        epoch: EpochId(3),
        votes: (0..3)
            .map(|i| BatchVote {
                validator: Address::from_bytes([i; 32]),
                proof: proof.clone(),
                signature: vec![i; 65],
            })
            .collect(),
    };
    let mut bytes = Vec::new();
    certificate.encode_into(&mut bytes);
    let decode = decode_all(QuorumCertificate::decode_from);
    assert_eq!(decode(&bytes), Some(certificate));
    assert_never_panics(
        "quorum certificate",
        hostile(&mut rng, &bytes, 8_000),
        |b| {
            // A decoded certificate's proofs are then walked; that must not panic either.
            decode(b).map(|c| {
                c.votes
                    .iter()
                    .map(|v| v.proof.root_for(&id(9)))
                    .collect::<Vec<_>>()
            })
        },
    );
    // Proofs with any shape at all.
    for _ in 0..50_000 {
        let proof = InclusionProof {
            leaf_count: match rng.below(3) {
                0 => rng.next() as u32,
                1 => u32::MAX,
                _ => rng.below(1_100) as u32,
            },
            index: if rng.below(2) == 0 {
                rng.next() as u32
            } else {
                rng.below(1_100) as u32
            },
            siblings: (0..rng.below(12)).map(|i| id(i as u8)).collect(),
        };
        let shown = format!("{proof:?}");
        assert!(
            catch_unwind(AssertUnwindSafe(|| proof.root_for(&id(1)))).is_ok(),
            "root_for panicked on {shown}"
        );
    }
}

#[test]
fn hostile_bitcoin_headers_never_panic() {
    let mut rng = XorShift(0x4254_4300_0003);
    let random = (0..2_000)
        .map(|_| {
            let n = rng.below(4) * 80 + rng.below(3) * 40 + rng.below(2_000);
            rng.bytes(n)
        })
        .collect();
    assert_never_panics(
        "genesis headers",
        random,
        BitcoinGenesisChainProof::from_bytes,
    );
    // Every exponent, both sign bits and edge mantissas, then random fields.
    let mut bits: Vec<u32> = Vec::new();
    for exp in 0..=255u32 {
        for mantissa in [0, 1, 0x7f, 0x80, 0xffff, 0x7f_ffff, 0x80_0000, 0xff_ffff] {
            bits.push((exp << 24) | mantissa);
        }
    }
    bits.extend((0..20_000).map(|_| rng.next() as u32));
    for &b in &bits {
        let result = catch_unwind(|| {
            if let Some(target) = expand_bitcoin_compact_target(b) {
                compact_from_bitcoin_target(&target);
            }
            let first = rng_free_time(b);
            bitcoin_next_work_required(b, first, b, 0x207f_ffff);
            bitcoin_next_work_required(0x1d00_ffff, first, b, b);
        });
        assert!(result.is_ok(), "nBits {b:#010x} panicked");
    }
}

/// A period start derived from the bits under test, so times before and after both occur.
fn rng_free_time(bits: u32) -> u32 {
    bits.rotate_left(13)
}
