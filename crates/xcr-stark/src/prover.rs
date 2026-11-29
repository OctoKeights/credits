//! The STARK prover.

use xcr_crypto::domain_hash;

use crate::field::{FieldElement, Fp, Fp3, P, batch_inverse};
use crate::merkle::{MerkleTree, hash_leaf};
use crate::poly::{coset_evaluate, coset_interpolate, domain_root, eval, eval_base, intt};
use crate::proof::{FriOpening, QueryOpening, StarkProof, row_bytes};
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

fn commit_rows<E: FieldElement>(cols: &[Vec<E>], lde: usize) -> (MerkleTree, Vec<Vec<u8>>) {
    let half = lde / 2;
    let leaves: Vec<Vec<u8>> = (0..half)
        .map(|j| {
            let lo: Vec<E> = cols.iter().map(|c| c[j]).collect();
            let hi: Vec<E> = cols.iter().map(|c| c[j + half]).collect();
            row_bytes(&lo, &hi)
        })
        .collect();
    let tree = MerkleTree::new(leaves.iter().map(|l| hash_leaf(l)).collect());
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
    prove_with(air, trace, params, seed, None::<&A>)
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
    let mut trace_coeffs = Vec::with_capacity(lay.width);
    let mut trace_lde = Vec::with_capacity(lay.width);
    for col in trace {
        let mut c = col.clone();
        c.extend((lay.rows..n).map(|_| rng.fp()));
        intt(&mut c, lay.g);
        trace_lde.push(coset_evaluate(&c, lay.offset, lde));
        trace_coeffs.push(c);
    }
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
        let excluded: Vec<Fp> = xs
            .iter()
            .map(|&x| {
                let mut acc = Fp::ONE;
                let mut gr = lay.g.pow((lay.rows - 1) as u64);
                for _ in lay.rows - 1..n {
                    acc *= x - gr;
                    gr *= lay.g;
                }
                acc
            })
            .collect();
        let vanishing: Vec<Fp> = xs.iter().map(|&x| x.pow(n as u64) - Fp::ONE).collect();
        batch_inverse(&vanishing)
            .into_iter()
            .zip(excluded)
            .map(|(v, e)| v * e)
            .collect()
    };
    let mut comp = vec![Fp3::ZERO; lde];
    let mut cur = vec![Fp::ZERO; lay.width];
    let mut next = vec![Fp::ZERO; lay.width];
    let mut per = vec![Fp::ZERO; lay.periodic.len()];
    let mut out = vec![Fp::ZERO; lay.num_constraints];
    for i in 0..lde {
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
        comp[i] = acc.mul_base(zerofier_inv[i]);
    }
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
    let comp_lde: Vec<Vec<Fp3>> = comp_polys
        .iter()
        .map(|c| coset_evaluate(c, lay.offset, lde))
        .collect();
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
    let inv_z = batch_inverse(&xs.iter().map(|&x| Fp3::from(x) - z).collect::<Vec<_>>());
    let inv_zg = batch_inverse(&xs.iter().map(|&x| Fp3::from(x) - zg).collect::<Vec<_>>());
    let mut layer: Vec<Fp3> = (0..lde)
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
            at_z * inv_z[i] + at_zg * inv_zg[i] + comp_lde[lay.chunks][i]
        })
        .collect();

    // 6. FRI: fold by 2 until the degree bound reaches the remainder size.
    let two_inv = Fp::new(2).inverse();
    let mut fri_trees: Vec<(MerkleTree, Vec<[Fp3; 2]>)> = Vec::new();
    let mut fri_roots = Vec::new();
    let mut layer_offset = lay.offset;
    let mut layer_root = lay.w;
    let mut fri_remainder = Vec::new();
    for k in 0..lay.fri_folds {
        let beta = tr.draw_fp3();
        let size = layer.len();
        let h = size / 2;
        let mut x_inv = layer_offset.inverse();
        let w_inv = layer_root.inverse();
        let folded: Vec<Fp3> = (0..h)
            .map(|p| {
                let (lo, hi) = (layer[p], layer[p + h]);
                let v = (lo + hi).mul_base(two_inv) + beta * (lo - hi).mul_base(two_inv * x_inv);
                x_inv *= w_inv;
                v
            })
            .collect();
        layer_offset *= layer_offset;
        layer_root *= layer_root;
        layer = folded;
        if k + 1 < lay.fri_folds {
            let hh = layer.len() / 2;
            let pairs: Vec<[Fp3; 2]> = (0..hh).map(|p| [layer[p], layer[p + hh]]).collect();
            let tree = MerkleTree::new(
                pairs
                    .iter()
                    .map(|pr| hash_leaf(&row_bytes(&pr[..1], &pr[1..])))
                    .collect(),
            );
            tr.absorb(tree.root().as_bytes());
            fri_roots.push(tree.root());
            fri_trees.push((tree, pairs));
        } else {
            let coeffs = coset_interpolate(&layer, layer_offset);
            if lie_for.is_none() && coeffs[lay.remainder_len..].iter().any(|c| *c != Fp3::ZERO) {
                return Err(StarkError::ConstraintsNotSatisfied);
            }
            fri_remainder = coeffs[..lay.remainder_len].to_vec();
            let mut bytes = Vec::new();
            fri_remainder.iter().for_each(|c| c.write_bytes(&mut bytes));
            tr.absorb(&bytes);
        }
    }
    debug_assert_eq!(layer_root, domain_root(layer.len()));

    // 7. Proof of work, then query openings.
    let pow_nonce = tr.grind(params.grinding_bits);
    let queries = (0..params.queries)
        .map(|_| {
            let p = tr.draw_index(half);
            let mut fri = Vec::with_capacity(fri_trees.len());
            let mut pos = p;
            for (tree, pairs) in &fri_trees {
                let leaf = pos % pairs.len();
                fri.push(FriOpening {
                    pair: pairs[leaf],
                    path: tree.prove(leaf),
                });
                pos = leaf;
            }
            QueryOpening {
                trace: decode_row(&trace_leaves[p]),
                trace_path: trace_tree.prove(p),
                composition: decode_row(&comp_leaves[p]),
                composition_path: comp_tree.prove(p),
                fri,
            }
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
        queries,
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
        let proof = prove_with(&lax, &[a, b], &params, [9; 32], Some(&real)).unwrap();
        // The lie passes the out-of-domain check, so only FRI stands in the way.
        assert_eq!(
            verify(&real, &proof, &params),
            Err(VerifyError::FriMismatch)
        );
    }
}
