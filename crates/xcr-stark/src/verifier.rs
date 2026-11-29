//! The STARK verifier.

use crate::field::{FieldElement, Fp, Fp3};
use crate::merkle::verify_path;
use crate::poly::eval;
use crate::proof::{StarkProof, row_bytes};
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
    let log_half = half.trailing_zeros() as usize;
    if proof.ood_trace.len() != w
        || proof.ood_trace_next.len() != w
        || proof.ood_composition.len() != lay.chunks
        || proof.fri_roots.len() != lay.fri_folds - 1
        || proof.fri_remainder.len() != lay.remainder_len
        || proof.queries.len() != params.queries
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
    let mut fri_betas = Vec::with_capacity(lay.fri_folds);
    for k in 0..lay.fri_folds {
        fri_betas.push(tr.draw_fp3());
        if k + 1 < lay.fri_folds {
            tr.absorb(proof.fri_roots[k].as_bytes());
        } else {
            let mut bytes = Vec::new();
            proof
                .fri_remainder
                .iter()
                .for_each(|c| c.write_bytes(&mut bytes));
            tr.absorb(&bytes);
        }
    }
    if !tr.check_pow(proof.pow_nonce, params.grinding_bits) {
        return Err(VerifyError::ProofOfWork);
    }

    let comp_width = lay.chunks + 1;
    let two_inv = Fp::new(2).inverse();
    let deep = |row: &[Fp], comp: &[Fp3], x: Fp| -> Fp3 {
        let xe = Fp3::from(x);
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
        at_z * (xe - z).inverse() + at_zg * (xe - zg).inverse() + comp[lay.chunks]
    };

    for q in &proof.queries {
        let p = tr.draw_index(half);
        if q.trace.len() != 2 * w
            || q.composition.len() != 2 * comp_width
            || q.trace_path.len() != log_half
            || q.composition_path.len() != log_half
            || q.fri.len() != lay.fri_folds - 1
        {
            return Err(VerifyError::Malformed);
        }
        let (t_lo, t_hi) = q.trace.split_at(w);
        let (c_lo, c_hi) = q.composition.split_at(comp_width);
        if !verify_path(&proof.trace_root, p, &row_bytes(t_lo, t_hi), &q.trace_path)
            || !verify_path(
                &proof.composition_root,
                p,
                &row_bytes(c_lo, c_hi),
                &q.composition_path,
            )
        {
            return Err(VerifyError::BadOpening);
        }
        let x = lay.offset * lay.w.pow(p as u64);
        let mut lo = deep(t_lo, c_lo, x);
        let mut hi = deep(t_hi, c_hi, -x);

        let mut pos = p;
        let mut size = lde;
        let mut layer_offset = lay.offset;
        let mut layer_root = lay.w;
        for k in 0..lay.fri_folds {
            let x = layer_offset * layer_root.pow(pos as u64);
            let folded = (lo + hi).mul_base(two_inv)
                + fri_betas[k] * (lo - hi).mul_base(two_inv * x.inverse());
            size /= 2;
            layer_offset *= layer_offset;
            layer_root *= layer_root;
            if k + 1 < lay.fri_folds {
                let pairs = size / 2;
                let leaf = pos % pairs;
                let opening = &q.fri[k];
                if opening.path.len() != pairs.trailing_zeros() as usize
                    || !verify_path(
                        &proof.fri_roots[k],
                        leaf,
                        &row_bytes(&opening.pair[..1], &opening.pair[1..]),
                        &opening.path,
                    )
                {
                    return Err(VerifyError::BadOpening);
                }
                if opening.pair[pos / pairs] != folded {
                    return Err(VerifyError::FriMismatch);
                }
                [lo, hi] = opening.pair;
                pos = leaf;
            } else {
                let y = layer_offset * layer_root.pow(pos as u64);
                if eval(&proof.fri_remainder, Fp3::from(y)) != folded {
                    return Err(VerifyError::FriMismatch);
                }
            }
        }
    }
    Ok(())
}
