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

//! The STARK prover.

use xcr_crypto::domain_hash;

use crate::field::{FieldElement, Fp, Fp3, P, batch_inverse};
use crate::fri;
use crate::merkle::{MerkleTree, hash_leaf};
use crate::par::{par_map, par_ranges};
use crate::poly::{coset_evaluate, coset_interpolate, domain_root, eval, eval_base, intt};
use crate::proof::{Opening, StarkProof, query_leaves, row_bytes};
use crate::{Air, Layout, StarkError, StarkParams};

/// Prover randomness (random trace rows and masks), expanded from a secret seed.
struct Rng {
    seed: [u8; 32],
    counter: u64,
}

impl Rng {
    fn fp(&mut self) -> Fp {
        loop {
            let h = domain_hash(
                "XCR.STARK.PROVER.RNG.V1",
                &[&self.seed, &self.counter.to_le_bytes()],
            );
            self.counter += 1;
            let v = u64::from_le_bytes(h.0[..8].try_into().unwrap());
            if v < P {
                return Fp::new(v);
            }
        }
    }
    fn fp3(&mut self) -> Fp3 {
        Fp3::new(self.fp(), self.fp(), self.fp())
    }
}

impl Drop for Rng {
    fn drop(&mut self) {
        self.seed.fill(0);
        self.counter = 0;
        std::hint::black_box(&mut self.seed);
        std::hint::black_box(&mut self.counter);
    }
}

fn commit_rows<E: FieldElement>(cols: &[Vec<E>], lde: usize) -> (MerkleTree, Vec<Vec<u8>>) {
    let half = lde / 2;
    let leaves: Vec<Vec<u8>> = par_ranges(half, 256, |r| {
        r.map(|j| {
            let lo: Vec<E> = cols.iter().map(|c| c[j]).collect();
            let hi: Vec<E> = cols.iter().map(|c| c[j + half]).collect();
            row_bytes(&lo, &hi)
        })
        .collect()
    });
    let tree = MerkleTree::new(par_map(&leaves, |l| hash_leaf(l)));
    (tree, leaves)
}

fn decode_row<E: FieldElement>(bytes: &[u8]) -> Vec<E> {
    bytes
        .chunks_exact(E::BYTES)
        .map(|c| E::read_bytes(c).unwrap())
        .collect()
}

/// Proves that `trace` (one `Vec` per column, each `air.trace_rows()` long) satisfies `air`.
///
/// `seed` must be fresh secret randomness (for example `xcr_crypto::os_random_32()`): it
/// generates the random rows and masks that make the proof zero knowledge.
pub fn prove<A: Air>(
    air: &A,
    trace: &[Vec<Fp>],
    params: &StarkParams,
    seed: [u8; 32],
) -> Result<StarkProof, StarkError> {
    prove_with(air, trace, params, seed, None::<&A>, false)
}

/// The prover, with an optional fault for soundness tests: if `lie_for` is set, the claimed
/// out-of-domain composition is altered to satisfy that AIR's constraints at `z`, while the
/// committed polynomials stay those of `air`. Only the low-degree test can then catch it.
pub(crate) fn prove_with<A: Air, B: Air>(
    air: &A,
    trace: &[Vec<Fp>],
    params: &StarkParams,
    seed: [u8; 32],
    lie_for: Option<&B>,
    project_first_layer: bool,
) -> Result<StarkProof, StarkError> {
    let lay = Layout::new(air, params)?;
    if trace.len() != lay.width || trace.iter().any(|c| c.len() != lay.rows) {
        return Err(StarkError::InvalidTrace(
            "trace shape does not match the AIR",
        ));
    }
    let mut rng = Rng { seed, counter: 0 };
    let (n, lde, blowup) = (lay.n, lay.lde, params.blowup);
    let half = lde / 2;

    // 1. Pad with random rows, interpolate and extend each column.
    //    The random padding is drawn in column order, then the columns are extended in
    //    parallel.
    let padded: Vec<Vec<Fp>> = trace
        .iter()
        .map(|col| {
            let mut c = col.clone();
            c.extend((lay.rows..n).map(|_| rng.fp()));
            c
        })
        .collect();
    let (trace_coeffs, trace_lde): (Vec<Vec<Fp>>, Vec<Vec<Fp>>) = par_map(&padded, |c| {
        let mut c = c.clone();
        intt(&mut c, lay.g);
        let extended = coset_evaluate(&c, lay.offset, lde);
        (c, extended)
    })
    .into_iter()
    .unzip();
    let (trace_tree, trace_leaves) = commit_rows(&trace_lde, lde);
    let mut tr = lay.transcript(air, params);
    tr.absorb(trace_tree.root().as_bytes());

    // 2. Composition polynomial: random combination of constraint and boundary quotients.
    let alphas: Vec<Fp3> = (0..lay.num_constraints).map(|_| tr.draw_fp3()).collect();
    let betas: Vec<Fp3> = (0..lay.boundaries.len()).map(|_| tr.draw_fp3()).collect();

    let xs: Vec<Fp> = {
        let mut x = lay.offset;
        (0..lde)
            .map(|_| {
                let v = x;
                x *= lay.w;
                v
            })
            .collect()
    };
    let periodic_lde: Vec<Vec<Fp>> = lay
        .periodic_polys()
        .iter()
        .zip(&lay.periodic)
        .map(|(coeffs, cycle)| {
            let k = cycle.len();
            coset_evaluate(coeffs, lay.offset.pow((n / k) as u64), k * blowup)
        })
        .collect();
    let zerofier_inv: Vec<Fp> = {
        let excluded_pts: Vec<Fp> = {
            let mut pts = Vec::with_capacity(n - (lay.rows - 1));
            let mut gr = lay.g.pow((lay.rows - 1) as u64);
            for _ in lay.rows - 1..n {
                pts.push(gr);
                gr *= lay.g;
            }
            pts
        };
        par_ranges(lde, 512, |range| {
            let slice = &xs[range];
            let vanishing: Vec<Fp> = slice.iter().map(|&x| x.pow(n as u64) - Fp::ONE).collect();
            batch_inverse(&vanishing)
                .into_iter()
                .zip(slice)
                .map(|(v_inv, &x)| {
                    let mut acc = Fp::ONE;
                    for &gr in &excluded_pts {
                        acc *= x - gr;
                    }
                    v_inv * acc
                })
                .collect()
        })
    };
    let mut comp: Vec<Fp3> = par_ranges(lde, 512, |range| {
        let mut cur = vec![Fp::ZERO; lay.width];
        let mut next = vec![Fp::ZERO; lay.width];
        let mut per = vec![Fp::ZERO; lay.periodic.len()];
        let mut out = vec![Fp::ZERO; lay.num_constraints];
        range
            .map(|i| {
                let ni = (i + blowup) % lde;
                for c in 0..lay.width {
                    cur[c] = trace_lde[c][i];
                    next[c] = trace_lde[c][ni];
                }
                for (p, vals) in per.iter_mut().zip(&periodic_lde) {
                    *p = vals[i % vals.len()];
                }
                air.evaluate(&cur, &next, &per, &mut out);
                let mut acc = Fp3::ZERO;
                for (a, &v) in alphas.iter().zip(&out) {
                    acc += a.mul_base(v);
                }
                acc.mul_base(zerofier_inv[i])
            })
            .collect()
    });
    for (b, beta) in lay.boundaries.iter().zip(&betas) {
        let gr = lay.g.pow(b.row as u64);
        let denoms: Vec<Fp> = xs.iter().map(|&x| x - gr).collect();
        for (i, inv) in batch_inverse(&denoms).into_iter().enumerate() {
            comp[i] += beta.mul_base((trace_lde[b.column][i] - b.value) * inv);
        }
    }
    let comp_coeffs = coset_interpolate(&comp, lay.offset);
    let bound = lay.chunks * lay.chunk_size;
    if comp_coeffs.iter().skip(bound).any(|c| *c != Fp3::ZERO) {
        return Err(StarkError::ConstraintsNotSatisfied);
    }

    // 3. Split into chunks of `chunk_size` coefficients, masked by random polynomials of degree
    //    < zk that cancel in sum_j x^(j * chunk_size) H_j(x); add the random FRI mask.
    let masks: Vec<Vec<Fp3>> = (0..=lay.chunks)
        .map(|j| {
            if j == 0 || j == lay.chunks {
                vec![Fp3::ZERO; lay.zk]
            } else {
                (0..lay.zk).map(|_| rng.fp3()).collect()
            }
        })
        .collect();
    let mut comp_polys: Vec<Vec<Fp3>> = (0..lay.chunks)
        .map(|j| {
            let mut h = vec![Fp3::ZERO; n];
            let start = (j * lay.chunk_size).min(comp_coeffs.len());
            let end = ((j + 1) * lay.chunk_size).min(comp_coeffs.len());
            h[..end - start].copy_from_slice(&comp_coeffs[start..end]);
            for t in 0..lay.zk {
                h[t] += masks[j][t];
                h[lay.chunk_size + t] -= masks[j + 1][t];
            }
            h
        })
        .collect();
    comp_polys.push((0..n - 1).map(|_| rng.fp3()).collect());
    let comp_lde: Vec<Vec<Fp3>> = par_map(&comp_polys, |c| coset_evaluate(c, lay.offset, lde));
    let (comp_tree, comp_leaves) = commit_rows(&comp_lde, lde);
    tr.absorb(comp_tree.root().as_bytes());

    // 4. Out-of-domain evaluations.
    let z = loop {
        let z = tr.draw_fp3();
        if z.pow(n as u64) != Fp3::ONE && z.pow(lde as u64) != Fp3::from(lay.offset.pow(lde as u64))
        {
            break z;
        }
    };
    let zg = z.mul_base(lay.g);
    let ood_trace: Vec<Fp3> = trace_coeffs.iter().map(|c| eval_base(c, z)).collect();
    let ood_trace_next: Vec<Fp3> = trace_coeffs.iter().map(|c| eval_base(c, zg)).collect();
    let mut ood_composition: Vec<Fp3> = comp_polys[..lay.chunks]
        .iter()
        .map(|c| eval(c, z))
        .collect();
    if let Some(target) = lie_for {
        let want = lay.composition_at(target, &alphas, &betas, &ood_trace, &ood_trace_next, z);
        let have = eval(&ood_composition, z.pow(lay.chunk_size as u64));
        ood_composition[0] += want - have;
    }
    let mut ood_bytes = Vec::new();
    for e in ood_trace
        .iter()
        .chain(&ood_trace_next)
        .chain(&ood_composition)
    {
        e.write_bytes(&mut ood_bytes);
    }
    tr.absorb(&ood_bytes);

    // 5. DEEP composition: one polynomial of degree < n - 1 whose low degree implies all of the
    //    above, plus the random mask.
    let a: Vec<Fp3> = (0..lay.width).map(|_| tr.draw_fp3()).collect();
    let a_next: Vec<Fp3> = (0..lay.width).map(|_| tr.draw_fp3()).collect();
    let b: Vec<Fp3> = (0..lay.chunks).map(|_| tr.draw_fp3()).collect();
    let inv_pairs: Vec<(Fp3, Fp3)> = par_ranges(lde, 512, |range| {
        let mut denoms = Vec::with_capacity(range.len() * 2);
        for &x in &xs[range] {
            let xe = Fp3::from(x);
            denoms.push(xe - z);
            denoms.push(xe - zg);
        }
        let invs = batch_inverse(&denoms);
        invs.as_chunks::<2>()
            .0
            .iter()
            .map(|p| (p[0], p[1]))
            .collect()
    });
    let mut layer: Vec<Fp3> = par_ranges(lde, 512, |range| {
        range
            .map(|i| {
                let mut at_z = Fp3::ZERO;
                let mut at_zg = Fp3::ZERO;
                for c in 0..lay.width {
                    let t = Fp3::from(trace_lde[c][i]);
                    at_z += a[c] * (t - ood_trace[c]);
                    at_zg += a_next[c] * (t - ood_trace_next[c]);
                }
                for j in 0..lay.chunks {
                    at_z += b[j] * (comp_lde[j][i] - ood_composition[j]);
                }
                let (iz, izg) = inv_pairs[i];
                at_z * iz + at_zg * izg + comp_lde[lay.chunks][i]
            })
            .collect()
    });

    // 6. FRI: fold by 2 (pairs line up with the trace openings), then by `fri_arity` per
    //    committed layer, until the degree bound reaches the remainder.
    let mut fri_layers: Vec<(MerkleTree, Vec<Fp3>)> = Vec::new();
    let mut fri_roots = Vec::new();
    let mut layer_offset = lay.offset;
    let mut layer_root = lay.w;
    let mut arity = 2;
    for k in 0..=lay.fri_layers {
        let beta = tr.draw_fp3();
        layer = fri::fold_layer(&layer, arity, layer_offset, layer_root, beta);
        if project_first_layer && k == 0 {
            // Fault: replace the first committed layer by the nearest low-degree function, so
            // every later layer and the remainder look honest.
            let mut c = coset_interpolate(&layer, layer_offset.pow(2));
            c[lay.n / 2..].iter_mut().for_each(|v| *v = Fp3::ZERO);
            layer = coset_evaluate(&c, layer_offset.pow(2), layer.len());
        }
        layer_offset = layer_offset.pow(arity as u64);
        layer_root = layer_root.pow(arity as u64);
        arity = lay.fri_arity;
        if k < lay.fri_layers {
            let leaves = layer.len() / arity;
            let tree = MerkleTree::new(par_ranges(leaves, 256, |range| {
                let mut leaf_buf = Vec::with_capacity(arity * Fp3::BYTES);
                range
                    .map(|j| {
                        leaf_buf.clear();
                        for t in 0..arity {
                            layer[j + t * leaves].write_bytes(&mut leaf_buf);
                        }
                        hash_leaf(&leaf_buf)
                    })
                    .collect()
            }));
            tr.absorb(tree.root().as_bytes());
            fri_roots.push(tree.root());
            fri_layers.push((tree, layer.clone()));
        }
    }
    debug_assert_eq!(layer_root, domain_root(layer.len()));
    let coeffs = coset_interpolate(&layer, layer_offset);
    if lie_for.is_none() && coeffs[lay.remainder_len..].iter().any(|c| *c != Fp3::ZERO) {
        return Err(StarkError::ConstraintsNotSatisfied);
    }
    let fri_remainder = coeffs[..lay.remainder_len].to_vec();
    let mut bytes = Vec::new();
    fri_remainder.iter().for_each(|c| c.write_bytes(&mut bytes));
    tr.absorb(&bytes);

    // 7. Proof of work, then the query openings, batched per tree.
    let pow_nonce = tr.grind(params.grinding_bits);
    let positions: Vec<usize> = (0..params.queries).map(|_| tr.draw_index(half)).collect();
    let layer_leaves: Vec<usize> = fri_layers
        .iter()
        .map(|(_, l)| l.len() / lay.fri_arity)
        .collect();
    let leaves = query_leaves(&positions, &layer_leaves);
    let trace_open = Opening {
        values: leaves[0]
            .iter()
            .flat_map(|&p| decode_row::<Fp>(&trace_leaves[p]))
            .collect(),
        proof: trace_tree.prove_batch(&leaves[0]),
    };
    let comp_open = Opening {
        values: leaves[0]
            .iter()
            .flat_map(|&p| decode_row::<Fp3>(&comp_leaves[p]))
            .collect(),
        proof: comp_tree.prove_batch(&leaves[0]),
    };
    let fri_open = fri_layers
        .iter()
        .zip(&leaves[1..])
        .map(|((tree, values), idx)| Opening {
            values: idx
                .iter()
                .flat_map(|&j| fri::coset_values(values, lay.fri_arity, j))
                .collect(),
            proof: tree.prove_batch(idx),
        })
        .collect();

    Ok(StarkProof {
        trace_root: trace_tree.root(),
        composition_root: comp_tree.root(),
        ood_trace,
        ood_trace_next,
        ood_composition,
        fri_roots,
        fri_remainder,
        pow_nonce,
        trace: trace_open,
        composition: comp_open,
        fri: fri_open,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Boundary, VerifyError, verify};

    struct Fib {
        output: Fp,
        lax: bool,
    }

    impl Air for Fib {
        fn id(&self) -> &'static str {
            "xcr-stark-unit-fib"
        }
        fn width(&self) -> usize {
            2
        }
        fn trace_rows(&self) -> usize {
            64
        }
        fn constraint_degree(&self) -> usize {
            1
        }
        fn num_constraints(&self) -> usize {
            2
        }
        fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], _: &[E], out: &mut [E]) {
            if self.lax {
                out.fill(E::ZERO);
            } else {
                out[0] = next[0] - cur[1];
                out[1] = next[1] - cur[0] - cur[1];
            }
        }
        fn boundaries(&self) -> Vec<Boundary> {
            vec![
                Boundary {
                    column: 0,
                    row: 0,
                    value: Fp::ONE,
                },
                Boundary {
                    column: 1,
                    row: 0,
                    value: Fp::ONE,
                },
                Boundary {
                    column: 1,
                    row: 63,
                    value: self.output,
                },
            ]
        }
        fn public_inputs(&self) -> Vec<u8> {
            self.output.value().to_le_bytes().to_vec()
        }
    }

    #[test]
    fn lying_at_the_out_of_domain_point_is_caught_by_fri() {
        // A trace that meets the boundaries for a false output but breaks the rule.
        let output = Fp::new(7);
        let mut a = vec![Fp::ONE; 64];
        let mut b = vec![Fp::ONE; 64];
        for i in 1..64 {
            a[i] = b[i - 1];
            b[i] = a[i - 1] + b[i - 1];
        }
        b[63] = output;
        let lax = Fib { output, lax: true };
        let real = Fib { output, lax: false };
        let params = StarkParams::DEFAULT;
        let proof = prove_with(
            &lax,
            &[a.clone(), b.clone()],
            &params,
            [9; 32],
            Some(&real),
            false,
        )
        .unwrap();
        // The lie passes the out-of-domain check, so only FRI stands in the way.
        assert_eq!(
            verify(&real, &proof, &params),
            Err(VerifyError::FriMismatch)
        );

        // A cheater who also makes the first FRI layer low degree passes the remainder
        // check; the fold from layer 0 to layer 1 still doesn't match.
        let proof = prove_with(&lax, &[a, b], &params, [9; 32], Some(&real), true).unwrap();
        assert_eq!(
            verify(&real, &proof, &params),
            Err(VerifyError::FriMismatch)
        );
    }
}
