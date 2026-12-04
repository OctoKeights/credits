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

//! The RPO permutation as STARK constraints, and a first statement built from it: knowledge of a
//! secret RPO hash chain (stage 3; the pool's Merkle-path circuit in stage 4 extends this).
//!
//! **Layout:** 12 columns hold the RPO state. Each permutation takes 8 rows: row `8i + r` holds
//! the state after `r` rounds, so row `8i + 7` is the output. A round is checked as
//! `MDS(sbox(MDS(s) + ARK1)) + ARK2 = next^7`, which avoids the inverse S-box (degree 7 on each
//! side). Public periodic columns give the round constants and a flag that is 1 on round rows.
//!
//! **Chain statement:** the first permutation hashes a secret 8-element block
//! (`merge(a, b)`); each later one computes `merge(previous digest, secret sibling)`. Between
//! permutations the digest is carried into the left half of the rate, the right half is free
//! (the secret sibling) and the capacity is reset to zero. The final digest is public.

use crate::air::{Air, Boundary};
use crate::field::{FieldElement, Fp};
use crate::rpo::{self, ALPHA, CAPACITY_START, Digest, NUM_ROUNDS, STATE_WIDTH, apply_mds};

/// Rows per permutation.
pub const CYCLE: usize = 8;

/// The RPO round constraints for one step (zero when `next` is one round after `cur`).
pub fn round_constraints<E: FieldElement>(
    cur: &[E],
    next: &[E],
    ark1: &[E],
    ark2: &[E],
) -> [E; STATE_WIDTH] {
    let mut s = [E::ZERO; STATE_WIDTH];
    s.copy_from_slice(&cur[..STATE_WIDTH]);
    let mut m = apply_mds(&s);
    for (x, k) in m.iter_mut().zip(ark1) {
        *x = (*x + *k).pow(ALPHA);
    }
    let m = apply_mds(&m);
    let mut out = [E::ZERO; STATE_WIDTH];
    for j in 0..STATE_WIDTH {
        out[j] = m[j] + ark2[j] - next[j].pow(ALPHA);
    }
    out
}

/// Periodic columns: the round flag, then ARK1 and ARK2 per state element (25 columns).
pub fn round_periodic_columns() -> Vec<Vec<Fp>> {
    let mut cols = Vec::with_capacity(1 + 2 * STATE_WIDTH);
    cols.push(
        (0..CYCLE)
            .map(|r| if r < NUM_ROUNDS { Fp::ONE } else { Fp::ZERO })
            .collect(),
    );
    for table in [rpo::ark1 as fn(usize) -> [Fp; STATE_WIDTH], rpo::ark2] {
        for j in 0..STATE_WIDTH {
            cols.push(
                (0..CYCLE)
                    .map(|r| {
                        if r < NUM_ROUNDS {
                            table(r)[j]
                        } else {
                            Fp::ZERO
                        }
                    })
                    .collect(),
            );
        }
    }
    cols
}

/// Proves knowledge of a secret block and secret siblings whose RPO chain ends at `digest`.
pub struct RpoChainAir {
    /// Number of permutations (1 = a single `merge` of the secret block).
    pub steps: usize,
    pub digest: Digest,
}

impl Air for RpoChainAir {
    fn id(&self) -> &'static str {
        "xcr-stark-rpo-chain-v1"
    }
    fn width(&self) -> usize {
        STATE_WIDTH
    }
    fn trace_rows(&self) -> usize {
        CYCLE * self.steps
    }
    fn constraint_degree(&self) -> usize {
        // The round flag (periodic, degree 1) times degree-7 round constraints.
        ALPHA as usize + 1
    }
    fn num_constraints(&self) -> usize {
        STATE_WIDTH
    }
    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        round_periodic_columns()
    }
    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        let flag = per[0];
        let round = round_constraints(cur, next, &per[1..13], &per[13..25]);
        for j in 0..STATE_WIDTH {
            // Between permutations: keep the digest, free sibling, zero capacity.
            let between = if j < 4 {
                next[j] - cur[j]
            } else if j < CAPACITY_START {
                E::ZERO
            } else {
                next[j]
            };
            out[j] = flag * round[j] + (E::ONE - flag) * between;
        }
    }
    fn boundaries(&self) -> Vec<Boundary> {
        let mut b: Vec<Boundary> = (CAPACITY_START..STATE_WIDTH)
            .map(|column| Boundary {
                column,
                row: 0,
                value: Fp::ZERO,
            })
            .collect();
        let last = self.trace_rows() - 1;
        b.extend((0..4).map(|column| Boundary {
            column,
            row: last,
            value: self.digest[column],
        }));
        b
    }
    fn public_inputs(&self) -> Vec<u8> {
        let mut v = (self.steps as u64).to_le_bytes().to_vec();
        self.digest
            .iter()
            .for_each(|d| v.extend_from_slice(&d.value().to_le_bytes()));
        v
    }
}

/// The execution trace (one column per state element) and the chain's final digest.
pub fn rpo_chain_trace(block: [Fp; 8], siblings: &[Digest]) -> (Vec<Vec<Fp>>, Digest) {
    let steps = 1 + siblings.len();
    let mut cols: Vec<Vec<Fp>> = (0..STATE_WIDTH)
        .map(|_| Vec::with_capacity(CYCLE * steps))
        .collect();
    let mut state = [Fp::ZERO; STATE_WIDTH];
    state[..8].copy_from_slice(&block);
    for step in 0..steps {
        if step > 0 {
            state[4..8].copy_from_slice(&siblings[step - 1]);
            state[CAPACITY_START..].fill(Fp::ZERO);
        }
        for r in 0..CYCLE {
            for (c, &v) in cols.iter_mut().zip(&state) {
                c.push(v);
            }
            if r < NUM_ROUNDS {
                rpo::apply_round(&mut state, r);
            }
        }
    }
    (cols, rpo::digest_of(&state))
}
