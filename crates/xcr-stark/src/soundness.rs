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

//! **Proven soundness** of a STARK statement under given [`StarkParams`] (XCR-21).
//!
//! [`StarkParams::conjectured_security_bits`] is the usual ethSTARK estimate
//! `queries * log2(blowup) + grinding`, which rests on the FRI proximity-gap *conjecture* (that
//! FRI stays sound up to the list-decoding capacity `1 - rho`). This module computes what is
//! *proven* instead: the DEEP-ALI + FRI soundness error in the Johnson (list-decoding) regime,
//! following the ethSTARK documentation (StarkWare, v1.2, section 5.10, Theorem 2) and the
//! proximity-gap theorem of Ben-Sasson, Carmon, Ishai, Kopparty and Saraf (BCIKS20,
//! "Proximity Gaps for Reed-Solomon Codes", Theorem 1.5 / 8.3).
//!
//! # Formula
//!
//! Notation: `F` the challenge field (the cubic extension of Goldilocks, `|F| = p^3 ~ 2^192`),
//! `rho = 1 / blowup` the code rate, `n` the padded trace length, `|D| = n * blowup` the
//! evaluation domain, `D` the AIR's constraint degree, `k = 2` opening points (`z`, `z g`),
//! `s` the number of queries, `g` the grinding bits, `w` the trace width, `c` the composition
//! chunks, and `a_1..a_r` the FRI folding arities (one fold by 2, then `fri_arity` per committed
//! layer). For any integer `m >= 3` set
//!
//! - proximity `theta = 1 - alpha` with `alpha = sqrt(rho) * (1 + 1 / (2m))` (inside the Johnson
//!   bound `1 - sqrt(rho)`), and
//! - list size `L = m / rho` (a coarser, larger bound than the Johnson list size
//!   `(m + 1/2) / sqrt(rho)` for every `rho <= 1/4`, so the result is conservative).
//!
//! The soundness error is at most the sum of
//!
//! ```text
//! e_ALI    = L / |F|                                          (constraint batching; every
//!                                                              constraint has its own challenge)
//! e_DEEP   = L * (D * (n + k - 1) + n) / (|F| - |D| - n)      (out-of-domain sampling)
//! e_COMMIT = B * (m + 1/2)^7 / (3 * rho^(3/2)) * |D|^2 / |F|  (proximity gaps, BCIKS20)
//!            with B = (2w + c) + sum_i (a_i - 1)               (one gap per batched function
//!                                                              and per folded coset element)
//! e_QUERY  = alpha^s * 2^(-g)                                 (FRI queries, after grinding)
//! ```
//!
//! and the proven security is `-log2(e_ALI + e_DEEP + e_COMMIT + e_QUERY)`, maximised over `m`.
//! `B` is deliberately generous: the DEEP batching coefficients are independent, which needs no
//! factor at all, but counting one gap per batched function costs only a few bits on a term
//! that sits near `2^-120`.
//!
//! The grinding term counts against a prover that pays `2^g` hash evaluations per attempt
//! (random-oracle model): it multiplies the cost of re-rolling the query positions, which is
//! the only term grinding protects. [`SoundnessReport::query_bits_without_grinding`] reports the
//! pure information-theoretic query term as well. Hash collision resistance (SHA-256 Merkle
//! trees and transcript) is a separate assumption and is not part of these numbers.
//!
//! Query positions are drawn independently and uniformly (with replacement), which is what the
//! `alpha^s` bound assumes; a repeated position only wastes a query, never helps a prover.

use crate::{Air, Layout, StarkError, StarkParams};

/// `log2 |F|` for the cubic extension of Goldilocks, rounded down: `3 * log2(2^64 - 2^32 + 1)`.
pub const CHALLENGE_FIELD_BITS: f64 = 191.99;

/// The proven soundness of one statement shape under one parameter set, term by term (each in
/// bits, `-log2` of its error).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SoundnessReport {
    /// The Johnson-regime parameter `m` that maximises the total.
    pub m: u32,
    pub ali_bits: f64,
    pub deep_bits: f64,
    pub commit_bits: f64,
    /// FRI query term including grinding.
    pub query_bits: f64,
    /// FRI query term alone (`-s * log2(alpha)`).
    pub query_bits_without_grinding: f64,
    /// `-log2` of the sum of all four errors.
    pub proven_bits: f64,
}

fn log2_sum(bits: &[f64]) -> f64 {
    // -log2(sum 2^-b_i), computed around the smallest b to stay in range.
    let min = bits.iter().copied().fold(f64::INFINITY, f64::min);
    let s: f64 = bits.iter().map(|b| (min - b).exp2()).sum();
    min - s.log2()
}

impl StarkParams {
    /// Proven soundness of proofs for `air` under these parameters (see the [module
    /// docs](crate::soundness) for the formula). Errors if the parameters are invalid for `air`.
    pub fn proven_security<A: Air>(&self, air: &A) -> Result<SoundnessReport, StarkError> {
        let lay = Layout::new(air, self)?;
        Ok(self.proven_security_for_shape(
            lay.n,
            air.constraint_degree(),
            lay.width,
            lay.chunks,
            lay.fri_layers,
        ))
    }

    /// The same bound from the statement's shape alone: padded trace length `n`, constraint
    /// degree, trace width, composition chunks and committed FRI layers.
    pub fn proven_security_for_shape(
        &self,
        n: usize,
        constraint_degree: usize,
        width: usize,
        chunks: usize,
        fri_layers: usize,
    ) -> SoundnessReport {
        let f = CHALLENGE_FIELD_BITS;
        let rho = 1.0 / self.blowup as f64;
        let n_f = n as f64;
        let domain = n_f * self.blowup as f64;
        let k = 2.0;
        let d = constraint_degree as f64;
        // One gap per batched DEEP function (trace at z and z g, each composition chunk), plus
        // `a - 1` per fold: the first fold by 2, then `fri_arity` per committed layer.
        let batched =
            (2 * width + chunks) as f64 + 1.0 + fri_layers as f64 * (self.fri_arity as f64 - 1.0);

        let mut best: Option<SoundnessReport> = None;
        for m in 3u32..=64 {
            let mf = f64::from(m);
            let list = mf / rho;
            let alpha = rho.sqrt() * (1.0 + 1.0 / (2.0 * mf));

            let ali_bits = f - list.log2();
            // |F| - |D| - n differs from |F| by far less than one part in 2^100.
            let deep_bits = f - (list * (d * (n_f + k - 1.0) + n_f)).log2();
            let commit_bits =
                f - (batched * (mf + 0.5).powi(7) / (3.0 * rho.powf(1.5)) * domain * domain).log2();
            let query_bits_without_grinding = -(self.queries as f64) * alpha.log2();
            let query_bits = query_bits_without_grinding + f64::from(self.grinding_bits);
            let proven_bits = log2_sum(&[ali_bits, deep_bits, commit_bits, query_bits]);
            let r = SoundnessReport {
                m,
                ali_bits,
                deep_bits,
                commit_bits,
                query_bits,
                query_bits_without_grinding,
                proven_bits,
            };
            if best.is_none_or(|b| r.proven_bits > b.proven_bits) {
                best = Some(r);
            }
        }
        best.expect("m ranges over a non-empty set")
    }
}
