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

//! The STARK verifier.

use crate::field::{FieldElement, Fp, Fp3, batch_inverse};
use crate::fri;
use crate::merkle::verify_batch;
use crate::poly::eval;
use crate::proof::{StarkProof, query_leaves, row_bytes};
use crate::{Air, Layout, StarkParams};

/// Why a proof was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The AIR or parameters are unusable.
    BadStatement,
    /// The proof has the wrong number of values somewhere.
    Malformed,
    /// The out-of-domain values don't satisfy the constraints.
    OodMismatch,
    ProofOfWork,
    /// A Merkle opening doesn't match its commitment.
    BadOpening,
    /// FRI folding is inconsistent: the committed polynomial is not of low degree.
    FriMismatch,
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let m = match self {
            Self::BadStatement => "unusable statement or parameters",
            Self::Malformed => "malformed proof",
            Self::OodMismatch => "constraints fail at the out-of-domain point",
            Self::ProofOfWork => "insufficient proof of work",
            Self::BadOpening => "opening does not match its commitment",
            Self::FriMismatch => "low-degree test failed",
        };
        f.write_str(m)
    }
}

/// Checks `proof` for the statement `air` under `params`.
pub fn verify<A: Air>(
    air: &A,
    proof: &StarkProof,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    let lay = Layout::new(air, params).map_err(|_| VerifyError::BadStatement)?;
    let (n, lde, w) = (lay.n, lay.lde, lay.width);
    let half = lde / 2;
    if proof.ood_trace.len() != w
        || proof.ood_trace_next.len() != w
        || proof.ood_composition.len() != lay.chunks
        || proof.fri_roots.len() != lay.fri_layers
        || proof.fri_remainder.len() != lay.remainder_len
    {
        return Err(VerifyError::Malformed);
    }

    let mut tr = lay.transcript(air, params);
    tr.absorb(proof.trace_root.as_bytes());
    let alphas: Vec<Fp3> = (0..lay.num_constraints).map(|_| tr.draw_fp3()).collect();
    let betas: Vec<Fp3> = (0..lay.boundaries.len()).map(|_| tr.draw_fp3()).collect();
    tr.absorb(proof.composition_root.as_bytes());
    let z = loop {
        let z = tr.draw_fp3();
        if z.pow(n as u64) != Fp3::ONE && z.pow(lde as u64) != Fp3::from(lay.offset.pow(lde as u64))
        {
            break z;
        }
    };
    let zg = z.mul_base(lay.g);

    // The constraints, evaluated at z from the claimed trace values, must match the claimed
    // composition chunks: H(z) = sum_j z^(j * chunk_size) H_j(z).
    let h = lay.composition_at(
        air,
        &alphas,
        &betas,
        &proof.ood_trace,
        &proof.ood_trace_next,
        z,
    );
    let z_chunk = z.pow(lay.chunk_size as u64);
    let claimed = eval(&proof.ood_composition, z_chunk);
    if h != claimed {
        return Err(VerifyError::OodMismatch);
    }
    let mut ood_bytes = Vec::new();
    for e in proof
        .ood_trace
        .iter()
        .chain(&proof.ood_trace_next)
        .chain(&proof.ood_composition)
    {
        e.write_bytes(&mut ood_bytes);
    }
    tr.absorb(&ood_bytes);

    let a: Vec<Fp3> = (0..w).map(|_| tr.draw_fp3()).collect();
    let a_next: Vec<Fp3> = (0..w).map(|_| tr.draw_fp3()).collect();
    let b: Vec<Fp3> = (0..lay.chunks).map(|_| tr.draw_fp3()).collect();
    let mut fri_betas = Vec::with_capacity(lay.fri_layers + 1);
    for root in &proof.fri_roots {
        fri_betas.push(tr.draw_fp3());
        tr.absorb(root.as_bytes());
    }
    fri_betas.push(tr.draw_fp3());
    let mut bytes = Vec::new();
    proof
        .fri_remainder
        .iter()
        .for_each(|c| c.write_bytes(&mut bytes));
    tr.absorb(&bytes);
    if !tr.check_pow(proof.pow_nonce, params.grinding_bits) {
        return Err(VerifyError::ProofOfWork);
    }
    let positions: Vec<usize> = (0..params.queries).map(|_| tr.draw_index(half)).collect();

    // Layer sizes: the uncommitted layer 0 (pairs), then each committed FRI layer (cosets).
    let arity = lay.fri_arity;
    let mut layer_leaves = Vec::with_capacity(lay.fri_layers);
    let mut size = half;
    for _ in 0..lay.fri_layers {
        layer_leaves.push(size / arity);
        size /= arity;
    }
    let leaves = query_leaves(&positions, &layer_leaves);

    // Check every batched opening against its commitment.
    let comp_width = lay.chunks + 1;
    let check = |root, depth: usize, idx: &[usize], values: &[u8], per_leaf: usize, proof| {
        values.len() == idx.len() * per_leaf
            && verify_batch(
                root,
                depth,
                &idx.iter()
                    .zip(values.chunks_exact(per_leaf.max(1)))
                    .map(|(&i, v)| (i, v))
                    .collect::<Vec<_>>(),
                proof,
            )
    };
    let elem_bytes = |es: &[Fp3]| row_bytes(es, &[]);
    let trace_bytes = row_bytes(&proof.trace.values, &[]);
    let comp_bytes = elem_bytes(&proof.composition.values);
    let depth0 = half.trailing_zeros() as usize;
    if proof.fri.len() != lay.fri_layers
        || !check(
            &proof.trace_root,
            depth0,
            &leaves[0],
            &trace_bytes,
            2 * w * Fp::BYTES,
            &proof.trace.proof,
        )
        || !check(
            &proof.composition_root,
            depth0,
            &leaves[0],
            &comp_bytes,
            2 * comp_width * Fp3::BYTES,
            &proof.composition.proof,
        )
    {
        return Err(VerifyError::BadOpening);
    }
    for (k, opening) in proof.fri.iter().enumerate() {
        if !check(
            &proof.fri_roots[k],
            layer_leaves[k].trailing_zeros() as usize,
            &leaves[k + 1],
            &elem_bytes(&opening.values),
            arity * Fp3::BYTES,
            &opening.proof,
        ) {
            return Err(VerifyError::BadOpening);
        }
    }
    let find = |idx: &[usize], i: usize| idx.binary_search(&i).unwrap();

    let deep_with_inv = |row: &[Fp], comp: &[Fp3], inv_xe_z: Fp3, inv_xe_zg: Fp3| -> Fp3 {
        let mut at_z = Fp3::ZERO;
        let mut at_zg = Fp3::ZERO;
        for c in 0..w {
            let t = Fp3::from(row[c]);
            at_z += a[c] * (t - proof.ood_trace[c]);
            at_zg += a_next[c] * (t - proof.ood_trace_next[c]);
        }
        for j in 0..lay.chunks {
            at_z += b[j] * (comp[j] - proof.ood_composition[j]);
        }
        at_z * inv_xe_z + at_zg * inv_xe_zg + comp[lay.chunks]
    };

    // Precompute `x = offset * w^p` and invert all `4 * queries` `(+-xe - z)`, `(+-xe - zg)`
    // extension-field denominators with a single Montgomery `batch_inverse` pass:
    let mut query_xs = Vec::with_capacity(positions.len());
    let mut deep_denoms = Vec::with_capacity(positions.len() * 4);
    for &p in &positions {
        let x = lay.offset * lay.w.pow(p as u64);
        let xe = Fp3::from(x);
        let neg_xe = Fp3::from(-x);
        query_xs.push(x);
        deep_denoms.push(xe - z);
        deep_denoms.push(xe - zg);
        deep_denoms.push(neg_xe - z);
        deep_denoms.push(neg_xe - zg);
    }
    let inv_deep_denoms = batch_inverse(&deep_denoms);

    for (q, &p) in positions.iter().enumerate() {
        // Layer 0: the DEEP polynomial at x and -x, from the trace and composition openings.
        let i = find(&leaves[0], p);
        let row = &proof.trace.values[i * 2 * w..(i + 1) * 2 * w];
        let comp = &proof.composition.values[i * 2 * comp_width..(i + 1) * 2 * comp_width];
        let x = query_xs[q];
        let inv_base = 4 * q;
        let pair = [
            deep_with_inv(
                &row[..w],
                &comp[..comp_width],
                inv_deep_denoms[inv_base],
                inv_deep_denoms[inv_base + 1],
            ),
            deep_with_inv(
                &row[w..],
                &comp[comp_width..],
                inv_deep_denoms[inv_base + 2],
                inv_deep_denoms[inv_base + 3],
            ),
        ];
        let mut value = fri::fold_coset(&pair, x, fri_betas[0]);
        let mut layer_offset = lay.offset.square();
        let mut layer_root = lay.w.square();
        let mut pos = p;
        for k in 0..lay.fri_layers {
            let cosets = layer_leaves[k];
            let leaf = pos % cosets;
            let j = find(&leaves[k + 1], leaf);
            let coset = &proof.fri[k].values[j * arity..(j + 1) * arity];
            if coset[pos / cosets] != value {
                return Err(VerifyError::FriMismatch);
            }
            let x = layer_offset * layer_root.pow(leaf as u64);
            value = fri::fold_coset(coset, x, fri_betas[k + 1]);
            layer_offset = layer_offset.pow(arity as u64);
            layer_root = layer_root.pow(arity as u64);
            pos = leaf;
        }
        let y = layer_offset * layer_root.pow(pos as u64);
        if eval(&proof.fri_remainder, Fp3::from(y)) != value {
            return Err(VerifyError::FriMismatch);
        }
    }
    Ok(())
}
