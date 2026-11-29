//! **Hash-based zero-knowledge STARKs** for the quantum-safe shielded pool
//! (`QUANTUM_READINESS.md` §6.7, stage 1).
//!
//! Everything here rests on hash functions and finite-field arithmetic, with no elliptic curves
//! or pairings, so a quantum computer only gets generic (Grover-type) speedups:
//!
//! - **Field:** Goldilocks `p = 2^64 - 2^32 + 1` for the trace; challenges come from the cubic
//!   extension (192 bits).
//! - **Commitments:** SHA-256 Merkle trees. **Fiat-Shamir:** a SHA-256 transcript.
//! - **Protocol:** DEEP-ALI with an FRI low-degree test (folding by 2, remainder sent in clear),
//!   plus proof-of-work grinding before the queries.
//! - **Zero knowledge:** the prover appends random rows to the trace (as many as the values the
//!   proof reveals about each trace column), masks the composition chunks with random
//!   polynomials that cancel in their sum, and adds a committed random polynomial to the FRI
//!   input. Openings, out-of-domain values and FRI layers are then statistically independent of
//!   the witness. This follows the standard construction but **has not been formally proven or
//!   audited for this code**.
//!
//! Security of the defaults ([`StarkParams::DEFAULT`]) is the usual *conjectured* FRI
//! estimate: `queries x log2(blowup) + grinding = 28 x 4 + 16 = 128` bits.

#![forbid(unsafe_code)]

pub mod air;
pub mod field;
pub mod merkle;
pub mod poly;
pub mod proof;
pub mod prover;
pub mod transcript;
pub mod verifier;

pub use air::{Air, Boundary};
pub use field::{FieldElement, Fp, Fp3};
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
    /// FRI stops folding once the degree bound reaches this (a power of two).
    pub remainder_degree: usize,
}

impl StarkParams {
    pub const DEFAULT: Self = Self {
        blowup: 16,
        queries: 28,
        grinding_bits: 16,
        remainder_degree: 8,
    };

    /// Conjectured soundness in bits (the ethSTARK / FRI proximity-gap conjecture).
    pub fn conjectured_security_bits(&self) -> u32 {
        self.queries as u32 * self.blowup.trailing_zeros() + self.grinding_bits
    }

    fn to_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..4].copy_from_slice(&(self.blowup as u32).to_le_bytes());
        out[4..8].copy_from_slice(&(self.queries as u32).to_le_bytes());
        out[8..12].copy_from_slice(&self.grinding_bits.to_le_bytes());
        out[12..].copy_from_slice(&(self.remainder_degree as u32).to_le_bytes());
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
    /// Number of FRI folds.
    pub fri_folds: usize,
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
        let zk = 2 * p.queries + 2;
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
        let fri_folds = (n / p.remainder_degree).trailing_zeros() as usize;
        Ok(Self {
            rows,
            width,
            n,
            lde,
            zk,
            chunk_size,
            chunks,
            fri_folds,
            remainder_len: p.remainder_degree,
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
        for (b, beta) in self.boundaries.iter().zip(betas) {
            let denom = z - Fp3::from(self.g.pow(b.row as u64));
            h += *beta * (at_z[b.column] - Fp3::from(b.value)) * denom.inverse();
        }
        h
    }
}
