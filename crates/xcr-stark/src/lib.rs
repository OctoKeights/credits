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

//! **Hash-based zero-knowledge STARKs** for the quantum-safe shielded pool
//! (`docs/QUANTUM_READINESS.md` §6.7, stages 1-4), with the RPO hash and its circuit ([`rpo`],
//! [`rpo_air`]) and the shielded pool itself ([`pool`], [`pool_air`]).
//!
//! Everything here rests on hash functions and finite-field arithmetic, with no elliptic curves
//! or pairings, so a quantum computer only gets generic (Grover-type) speedups:
//!
//! - **Field:** Goldilocks `p = 2^64 - 2^32 + 1` for the trace; challenges come from the cubic
//!   extension (192 bits).
//! - **Commitments:** SHA-256 Merkle trees. **Fiat-Shamir:** a SHA-256 transcript.
//! - **Protocol:** DEEP-ALI with an FRI low-degree test (one fold by 2, then by 8; remainder sent in clear),
//!   plus proof-of-work grinding before the queries.
//! - **Zero knowledge:** the prover appends random rows to the trace (as many as the values the
//!   proof reveals about each trace column), masks the composition chunks with random
//!   polynomials that cancel in their sum, and adds a committed random polynomial to the FRI
//!   input. Openings, out-of-domain values and FRI layers are then statistically independent of
//!   the witness. This follows the standard construction but **has not been formally proven or
//!   audited for this code**.
//!
//! Security of the defaults ([`StarkParams::DEFAULT`]: blowup 32, 36 queries, 20 grinding bits)
//! is stated as **proven** soundness (XCR-21): at least 109 bits for every statement the node
//! verifies, from the Johnson-regime DEEP-ALI + FRI bound in [`soundness`] (89 bits from the
//! queries alone, 20 from grinding). The usual *conjectured* estimate
//! `queries x log2(blowup) + grinding = 36 x 5 + 20 = 200` bits is no longer what the parameters
//! are chosen by; the previous set (blowup 16, 27 queries) met 128 conjectured bits but only 73
//! proven.

#![forbid(unsafe_code)]

pub mod air;
pub mod clean_origin;
pub mod field;
pub mod fri;
pub mod holder_signal;
pub mod merkle;
pub mod par;
pub mod poly;
pub mod pool;
pub mod pool_air;
pub mod pool_innocence;
pub mod pool_tx;
pub mod pq_reserves;
pub mod proof;
pub mod prover;
pub mod rpo;
pub mod rpo_air;
pub mod soundness;
pub mod transcript;
pub mod verifier;

mod release_probe;
pub use release_probe::release_probe;

pub use air::{Air, Boundary};
pub use clean_origin::{
    CleanOriginProof, CleanOriginStatement, CleanOriginWitness, compute_exclusion_nullifier,
    prove_clean_origin, verify_clean_origin,
};
pub use field::{FieldElement, Fp, Fp3};
pub use pq_reserves::{
    PqCustomerReserveEntry, PqSolvencyProof, PqSolvencyStatement, build_pq_customer_tree,
    customer_leaf_commitment, prove_pq_solvency, solvency_liability_commitment, verify_pq_solvency,
};
pub use proof::StarkProof;
pub use prover::prove;
pub use verifier::{VerifyError, verify};

use field::GENERATOR;

/// Proof parameters. Prover and verifier must use the same ones (they are bound into the
/// transcript).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StarkParams {
    /// Low-degree extension factor (a power of two, larger than the constraint degree).
    pub blowup: usize,
    pub queries: usize,
    pub grinding_bits: u32,
    /// FRI folds by 2 once, then by this arity (a power of two, 2 to 16) per committed layer.
    pub fri_arity: usize,
    /// FRI stops folding once the degree bound is at most this (a power of two).
    pub remainder_degree: usize,
}

impl StarkParams {
    /// The consensus parameter set: every pool, clean-origin and solvency proof is made and
    /// checked with it. Chosen for at least 100 bits of proven soundness on every statement shape
    /// (tests in `pool_air`, `clean_origin`, `pq_reserves`), with the largest pool transaction
    /// (two inputs, two outputs with full memos, a hybrid-signed deposit and a withdrawal) at
    /// about 81 KB, inside `pool_tx::MAX_POOL_TX_BYTES` (100 KiB).
    pub const DEFAULT: Self = Self {
        blowup: 32,
        queries: 36,
        grinding_bits: 20,
        fri_arity: 8,
        remainder_degree: 16,
    };

    /// Conjectured soundness in bits (the ethSTARK / FRI proximity-gap conjecture). Parameters
    /// are chosen by [`StarkParams::proven_security`] instead; see [`soundness`].
    pub fn conjectured_security_bits(&self) -> u32 {
        self.queries as u32 * self.blowup.trailing_zeros() + self.grinding_bits
    }

    /// Zero-knowledge randomizer count (`[CRY-03]`): `2 * queries` paired trace openings plus
    /// `6` extra randomizer degrees of freedom covering out-of-domain and DEEP composition
    /// evaluations (`0` when `queries == 0`).
    #[inline]
    pub const fn zk(&self) -> usize {
        if self.queries == 0 {
            0
        } else {
            2 * self.queries + 6
        }
    }

    fn to_bytes(self) -> [u8; 20] {
        let mut out = [0u8; 20];
        out[..4].copy_from_slice(&(self.blowup as u32).to_le_bytes());
        out[4..8].copy_from_slice(&(self.queries as u32).to_le_bytes());
        out[8..12].copy_from_slice(&self.grinding_bits.to_le_bytes());
        out[12..16].copy_from_slice(&(self.fri_arity as u32).to_le_bytes());
        out[16..].copy_from_slice(&(self.remainder_degree as u32).to_le_bytes());
        out
    }
}

/// Why a proof could not be produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StarkError {
    InvalidParams(&'static str),
    InvalidTrace(&'static str),
    /// The trace does not satisfy the AIR (or the AIR understates its constraint degree).
    ConstraintsNotSatisfied,
}

impl core::fmt::Display for StarkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidParams(m) => write!(f, "invalid STARK parameters: {m}"),
            Self::InvalidTrace(m) => write!(f, "invalid trace: {m}"),
            Self::ConstraintsNotSatisfied => write!(f, "the trace does not satisfy the AIR"),
        }
    }
}

/// Sizes derived from the AIR and the parameters, shared by prover and verifier.
#[derive(Clone, Debug)]
pub(crate) struct Layout {
    pub rows: usize,
    pub width: usize,
    /// Padded trace length (power of two).
    pub n: usize,
    /// Low-degree-extension domain size `n * blowup`.
    pub lde: usize,
    /// Random rows (and mask degree): the number of values revealed per committed polynomial.
    pub zk: usize,
    /// Coefficients per composition chunk, `n - zk`.
    pub chunk_size: usize,
    pub chunks: usize,
    pub fri_arity: usize,
    /// Committed FRI layers (each folded by `fri_arity`); the first fold, by 2, is uncommitted.
    pub fri_layers: usize,
    pub remainder_len: usize,
    pub offset: Fp,
    /// Trace-domain generator.
    pub g: Fp,
    /// LDE-domain generator.
    pub w: Fp,
    pub periodic: Vec<Vec<Fp>>,
    pub boundaries: Vec<Boundary>,
    pub num_constraints: usize,
}

impl Layout {
    pub fn new<A: Air>(air: &A, params: &StarkParams) -> Result<Self, StarkError> {
        let p = params;
        if !p.blowup.is_power_of_two() || p.blowup < 2 {
            return Err(StarkError::InvalidParams(
                "blowup must be a power of two >= 2",
            ));
        }
        if air.constraint_degree() == 0 || air.constraint_degree() >= p.blowup {
            return Err(StarkError::InvalidParams(
                "constraint degree must be between 1 and blowup - 1",
            ));
        }
        if p.queries == 0 || p.queries > 255 || p.grinding_bits > 32 {
            return Err(StarkError::InvalidParams(
                "1..255 queries, at most 32 grinding bits",
            ));
        }
        if !p.fri_arity.is_power_of_two() || !(2..=16).contains(&p.fri_arity) {
            return Err(StarkError::InvalidParams("FRI arity must be 2, 4, 8 or 16"));
        }
        if !p.remainder_degree.is_power_of_two() {
            return Err(StarkError::InvalidParams(
                "remainder degree must be a power of two",
            ));
        }
        let rows = air.trace_rows();
        let width = air.width();
        if rows < 2 || width == 0 {
            return Err(StarkError::InvalidTrace(
                "need at least 2 rows and 1 column",
            ));
        }
        let periodic = air.periodic_columns();
        if periodic
            .iter()
            .any(|c| c.len() < 2 || !c.len().is_power_of_two())
        {
            return Err(StarkError::InvalidParams(
                "periodic columns need a power-of-two length >= 2",
            ));
        }
        let boundaries = air.boundaries();
        if boundaries
            .iter()
            .any(|b| b.row >= rows || b.column >= width)
        {
            return Err(StarkError::InvalidParams("boundary outside the trace"));
        }
        let zk = p.zk();
        let longest_period = periodic.iter().map(Vec::len).max().unwrap_or(0);
        let n = (rows + zk)
            .max(longest_period)
            .max(2 * p.remainder_degree)
            .max(16)
            .next_power_of_two();
        let lde = n * p.blowup;
        if lde.trailing_zeros() > field::TWO_ADICITY {
            return Err(StarkError::InvalidParams("trace too long"));
        }
        let d = air.constraint_degree();
        // Exclusive degree bound of the composition polynomial: transition quotients have
        // degree <= d(n-1) - (rows-1), boundary quotients <= n-2.
        let comp_bound = (d * (n - 1) + 2 - rows).max(n - 1);
        let chunk_size = n - zk;
        let chunks = comp_bound.div_ceil(chunk_size).max(2);
        let mut bound = n / 2;
        let mut fri_layers = 0;
        while bound > p.remainder_degree {
            bound = (bound / p.fri_arity).max(1);
            fri_layers += 1;
        }
        Ok(Self {
            rows,
            width,
            n,
            lde,
            zk,
            chunk_size,
            chunks,
            fri_arity: p.fri_arity,
            fri_layers,
            remainder_len: bound,
            offset: GENERATOR,
            g: poly::domain_root(n),
            w: poly::domain_root(lde),
            periodic,
            boundaries,
            num_constraints: air.num_constraints(),
        })
    }

    /// The transcript's starting point: statement, public inputs, parameters and shape.
    pub fn transcript<A: Air>(&self, air: &A, params: &StarkParams) -> transcript::Transcript {
        let mut t = transcript::Transcript::new(air.id().as_bytes());
        t.absorb(&air.public_inputs());
        t.absorb(&params.to_bytes());
        let mut shape = Vec::with_capacity(24);
        shape.extend_from_slice(&(self.rows as u64).to_le_bytes());
        shape.extend_from_slice(&(self.width as u64).to_le_bytes());
        shape.extend_from_slice(&(self.num_constraints as u64).to_le_bytes());
        t.absorb(&shape);
        t
    }

    /// `x^n - 1` over the product of `(x - g^r)` for the rows where no transition applies
    /// (`r >= rows - 1`): the transition zerofier, inverted.
    pub fn transition_zerofier_inv<E: FieldElement>(&self, x: E) -> E {
        let mut excluded = E::ONE;
        let mut gr = self.g.pow((self.rows - 1) as u64);
        for _ in self.rows - 1..self.n {
            excluded *= x - E::from(gr);
            gr *= self.g;
        }
        excluded * (x.pow(self.n as u64) - E::ONE).inverse()
    }

    /// Each periodic column's coefficients (as a polynomial in `y = x^(n / period)`).
    pub fn periodic_polys(&self) -> Vec<Vec<Fp>> {
        self.periodic
            .iter()
            .map(|cycle| poly::coset_interpolate(cycle, Fp::ONE))
            .collect()
    }
}

impl Layout {
    /// The composition polynomial's value at `z`, computed from claimed trace values at `z`
    /// and `z g` (what the out-of-domain composition chunks must add up to).
    pub fn composition_at<A: Air>(
        &self,
        air: &A,
        alphas: &[Fp3],
        betas: &[Fp3],
        at_z: &[Fp3],
        at_zg: &[Fp3],
        z: Fp3,
    ) -> Fp3 {
        let periodic_at_z: Vec<Fp3> = self
            .periodic_polys()
            .iter()
            .zip(&self.periodic)
            .map(|(coeffs, cycle)| poly::eval_base(coeffs, z.pow((self.n / cycle.len()) as u64)))
            .collect();
        let mut out = vec![Fp3::ZERO; self.num_constraints];
        air.evaluate(at_z, at_zg, &periodic_at_z, &mut out);
        let mut h = Fp3::ZERO;
        for (a, v) in alphas.iter().zip(&out) {
            h += *a * *v;
        }
        h *= self.transition_zerofier_inv(z);
        if !self.boundaries.is_empty() {
            let denoms: Vec<Fp3> = self
                .boundaries
                .iter()
                .map(|b| z - Fp3::from(self.g.pow(b.row as u64)))
                .collect();
            let inv_denoms = field::batch_inverse(&denoms);
            for ((b, beta), inv_d) in self.boundaries.iter().zip(betas).zip(inv_denoms) {
                h += *beta * (at_z[b.column] - Fp3::from(b.value)) * inv_d;
            }
        }
        h
    }
}
