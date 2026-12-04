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

//! STARK proofs of RPO hash chains: the permutation circuit matches the reference hash, honest
//! proofs verify, and the secrets don't appear in the proof.

use xcr_stark::rpo::{self, Digest};
use xcr_stark::rpo_air::{RpoChainAir, rpo_chain_trace};
use xcr_stark::{Fp, StarkError, StarkParams, StarkProof, prove, verify};

const PARAMS: StarkParams = StarkParams::DEFAULT;

fn secret(seed: u64, n: usize) -> Vec<Fp> {
    let mut s = seed;
    (0..n)
        .map(|_| {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            Fp::new(s)
        })
        .collect()
}

fn chain(seed: u64, steps: usize) -> ([Fp; 8], Vec<Digest>) {
    let block: [Fp; 8] = secret(seed, 8).try_into().unwrap();
    let siblings = (1..steps)
        .map(|i| secret(seed + 100 * i as u64, 4).try_into().unwrap())
        .collect();
    (block, siblings)
}

#[test]
fn the_trace_computes_the_reference_hash() {
    let (block, siblings) = chain(1, 5);
    let (_, digest) = rpo_chain_trace(block, &siblings);
    let mut expect = rpo::merge(
        &[block[0], block[1], block[2], block[3]],
        &[block[4], block[5], block[6], block[7]],
    );
    for s in &siblings {
        expect = rpo::merge(&expect, s);
    }
    assert_eq!(digest, expect);
}

#[test]
fn a_hash_chain_proof_verifies_and_hides_the_secrets() {
    let (block, siblings) = chain(2, 20);
    let (trace, digest) = rpo_chain_trace(block, &siblings);
    let air = RpoChainAir { steps: 20, digest };
    let proof = prove(&air, &trace, &PARAMS, [11; 32]).unwrap();
    assert_eq!(verify(&air, &proof, &PARAMS), Ok(()));
    let bytes = proof.to_bytes();
    eprintln!("20-step RPO chain (160 rows): {} bytes", bytes.len());
    assert_eq!(StarkProof::from_bytes(&bytes).as_ref(), Some(&proof));

    // No secret input value appears anywhere in the proof.
    for v in block.iter().chain(siblings.iter().flatten()) {
        let needle = v.value().to_le_bytes();
        assert!(
            !bytes.windows(8).any(|w| w == needle),
            "secret {v:?} leaked"
        );
    }

    // The proof is for this digest only.
    let mut other = digest;
    other[0] += Fp::ONE;
    assert!(
        verify(
            &RpoChainAir {
                steps: 20,
                digest: other
            },
            &proof,
            &PARAMS
        )
        .is_err()
    );
    assert!(verify(&RpoChainAir { steps: 19, digest }, &proof, &PARAMS).is_err());
}

#[test]
fn a_wrong_digest_or_a_broken_round_cannot_be_proven() {
    let (block, siblings) = chain(3, 4);
    let (mut trace, digest) = rpo_chain_trace(block, &siblings);
    let mut wrong = digest;
    wrong[3] += Fp::ONE;
    assert_eq!(
        prove(
            &RpoChainAir {
                steps: 4,
                digest: wrong
            },
            &trace,
            &PARAMS,
            [12; 32]
        )
        .unwrap_err(),
        StarkError::ConstraintsNotSatisfied
    );
    // Tamper with one state element in the middle of a permutation.
    trace[5][11] += Fp::ONE;
    assert_eq!(
        prove(&RpoChainAir { steps: 4, digest }, &trace, &PARAMS, [12; 32]).unwrap_err(),
        StarkError::ConstraintsNotSatisfied
    );
    // Non-zero capacity going into the next permutation breaks the merge rule.
    let (mut trace, digest) = rpo_chain_trace(block, &siblings);
    trace[9][8] += Fp::ONE;
    assert_eq!(
        prove(&RpoChainAir { steps: 4, digest }, &trace, &PARAMS, [12; 32]).unwrap_err(),
        StarkError::ConstraintsNotSatisfied
    );
}
