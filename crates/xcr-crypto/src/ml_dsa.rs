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

//! **FIPS 204 ML-DSA** (Module-Lattice-Based Digital Signature Algorithm) in pure safe Rust.
//!
//! Implements key generation, signing and verification for all three standard parameter
//! sets ([`ML_DSA_44`], [`ML_DSA_65`], [`ML_DSA_87`]). Credits uses **ML-DSA-65** for its
//! hybrid quantum-safe signatures (`docs/QUANTUM_READINESS.md`, D2/D3); the other two sets are
//! kept because they share every code path and give the NIST test vectors more coverage.
//!
//! Interfaces, as named in FIPS 204:
//! - [`MlDsaParams::sign`] / [`MlDsaParams::verify`]: pure ML-DSA with a context string
//!   (Algorithms 2 and 3). This is what applications should use.
//! - [`MlDsaParams::sign_internal`] / [`MlDsaParams::verify_internal`]: Algorithms 7 and 8 on
//!   an already-formatted message `M'`.
//! - [`MlDsaParams::sign_mu`] / [`MlDsaParams::verify_mu`]: the same with an externally
//!   computed message representative `μ`.
//!
//! HashML-DSA (pre-hashed signing) is not implemented; Credits doesn't use it.
//!
//! Checked against the official NIST ACVP ML-DSA vectors (`tests/fips204_nist_vectors.rs`).
//!
//! Side channels: arithmetic on secret values is branch-free (no secret-dependent branches,
//! table lookups or variable-time division). As FIPS 204 allows, the number of signing
//! attempts and the rejection-sampling loops are not constant-time. Secret intermediate values
//! are wiped when dropped.

#![allow(clippy::needless_range_loop)]

use core::hint::black_box;

use crate::keccak::{Shake128, Shake256};

/// The ML-DSA modulus `q = 2^23 - 2^13 + 1`.
pub const Q: i32 = 8_380_417;
const N: usize = 256;
/// Dropped bits from `t` (FIPS 204 Table 1).
const D: u32 = 13;
/// `256^-1 mod q` (FIPS 204 Algorithm 42).
const N_INV: i32 = 8_347_681;
/// Primitive 512th root of unity mod `q`.
const ZETA: i64 = 1753;

type Poly = [i32; N];

const fn bitrev8(mut x: usize) -> usize {
    let mut r = 0;
    let mut i = 0;
    while i < 8 {
        r = (r << 1) | (x & 1);
        x >>= 1;
        i += 1;
    }
    r
}

const fn pow_mod_q(base: i64, mut exp: usize) -> i64 {
    let q = Q as i64;
    let mut result = 1i64;
    let mut b = base % q;
    while exp > 0 {
        if exp & 1 == 1 {
            result = result * b % q;
        }
        b = b * b % q;
        exp >>= 1;
    }
    result
}

/// `zetas[m] = ζ^BitRev8(m) mod q` (FIPS 204 Appendix B), computed at compile time.
const ZETAS: [i32; N] = {
    let mut z = [0i32; N];
    let mut m = 0;
    while m < N {
        z[m] = pow_mod_q(ZETA, bitrev8(m)) as i32;
        m += 1;
    }
    z
};

// ---------------------------------------------------------------------------------------------
// Branch-free modular arithmetic on canonical representatives in [0, q)
// ---------------------------------------------------------------------------------------------

#[inline(always)]
const fn add_q(a: i32, b: i32) -> i32 {
    let s = a + b - Q;
    s + ((s >> 31) & Q)
}

#[inline(always)]
const fn sub_q(a: i32, b: i32) -> i32 {
    let s = a - b;
    s + ((s >> 31) & Q)
}

/// `a * b mod q` for `a, b` in `[0, q)`, in constant time on every target.
///
/// It never uses `%` or `/`: a compiler turns division by a constant into a multiply-and-shift
/// only where the target has a fast wide multiply, and elsewhere (many 32-bit and embedded
/// targets) calls a library division routine whose running time depends on its operands,
/// which here are secret key and nonce coefficients. See [`reduce_q`].
#[inline(always)]
const fn mul_q(a: i32, b: i32) -> i32 {
    reduce_q(a as u64 * b as u64)
}

/// `x mod q` for any `x < 2^46` (every product of two values in `[0, q)` is below `q^2 < 2^46`),
/// using only shifts, masks, additions and one branch-free conditional subtraction.
///
/// `q = 2^23 - 2^13 + 1`, so `2^23 ≡ 2^13 - 1 (mod q)`, and writing `x = hi·2^23 + lo` gives
/// `x ≡ hi·(2^13 - 1) + lo`. Three such folds take `x < 2^46` below `2^36 + 2^23`, then below
/// `2^26 + 2^23`, then below `9·(2^13 - 1) + 2^23 < 2q`; one conditional subtraction of `q`
/// finishes. The unit tests check this against `%` exhaustively below `2^27`, for every
/// `a · (q - 1)`, at the edges, and for millions of pseudo-random products.
#[inline(always)]
const fn reduce_q(x: u64) -> i32 {
    const LO: u64 = (1 << 23) - 1;
    #[inline(always)]
    const fn fold(x: u64) -> u64 {
        let hi = x >> 23;
        (hi << 13) - hi + (x & LO)
    }
    let r = fold(fold(fold(x))) as i64 - Q as i64; // in [-q, q)
    (r + ((r >> 63) & Q as i64)) as i32
}

/// Canonical `[0, q)` to centered `(-(q-1)/2, (q-1)/2]`, i.e. `r mod± q`.
#[inline(always)]
const fn centered(a: i32) -> i32 {
    a - ((((Q - 1) / 2) - a) >> 31 & Q)
}

/// Any value in `(-q, q)` to canonical `[0, q)`.
#[inline(always)]
const fn canonical(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

#[inline(always)]
const fn abs_centered(a: i32) -> i32 {
    let c = centered(a);
    let mask = c >> 31;
    (c ^ mask) - mask
}

/// `true` if any coefficient has `|c mod± q| >= bound` (FIPS 204 infinity norm check).
/// Scans every coefficient across all polynomials without short-circuiting so neither the
/// failing index nor coefficient magnitude leaks through branch timing.
fn exceeds(polys: &[Poly], bound: i32) -> bool {
    let limit = bound - 1;
    let mut bad = 0u8;
    for p in polys {
        for &c in p {
            bad |= (((limit - abs_centered(c)) >> 31) as u8) & 1;
        }
    }
    black_box(bad) != 0
}

/// FIPS 204 Algorithm 41.
fn ntt(w: &mut Poly) {
    let mut m = 0;
    let mut len = 128;
    while len >= 1 {
        let mut start = 0;
        while start < N {
            m += 1;
            let z = ZETAS[m];
            for j in start..start + len {
                let t = mul_q(z, w[j + len]);
                w[j + len] = sub_q(w[j], t);
                w[j] = add_q(w[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// FIPS 204 Algorithm 42.
fn inv_ntt(w: &mut Poly) {
    let mut m = N;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let z = Q - ZETAS[m];
            for j in start..start + len {
                let t = w[j];
                w[j] = add_q(t, w[j + len]);
                w[j + len] = mul_q(z, sub_q(t, w[j + len]));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in w.iter_mut() {
        *c = mul_q(N_INV, *c);
    }
}

fn pointwise(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0; N];
    for i in 0..N {
        out[i] = mul_q(a[i], b[i]);
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Zeroize-on-drop containers for secret intermediates
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct PolyVec(Vec<Poly>);

impl PolyVec {
    fn zero(len: usize) -> Self {
        Self(vec![[0; N]; len])
    }

    fn ntt(&self) -> Self {
        let mut out = self.clone();
        out.0.iter_mut().for_each(ntt);
        out
    }
}

impl core::ops::Deref for PolyVec {
    type Target = [Poly];
    fn deref(&self) -> &[Poly] {
        &self.0
    }
}

impl core::ops::DerefMut for PolyVec {
    fn deref_mut(&mut self) -> &mut [Poly] {
        &mut self.0
    }
}

impl Drop for PolyVec {
    fn drop(&mut self) {
        for p in self.0.iter_mut() {
            p.fill(0);
        }
        black_box(&self.0);
    }
}

struct SecretBytes<const L: usize>([u8; L]);

impl<const L: usize> Drop for SecretBytes<L> {
    fn drop(&mut self) {
        crate::zeroize_bytes(&mut self.0);
    }
}

/// Encoded ML-DSA secret key, wiped from memory when dropped.
#[derive(Clone)]
pub struct MlDsaSecretKey(Vec<u8>);

impl MlDsaSecretKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl Drop for MlDsaSecretKey {
    fn drop(&mut self) {
        crate::zeroize_bytes(&mut self.0);
    }
}

/// Pre-expanded ML-DSA public key caching `tr = H(pk, 64)`, the NTT matrix `Â`, and
/// `NTT(t₁ · 2^d)` so repeated signature verifications skip `SHAKE128` matrix sampling,
/// `SHAKE256(pk)`, and `t₁` NTTs (~3.5x faster).
#[derive(Clone)]
pub struct PreparedMlDsaPublicKey {
    params: MlDsaParams,
    tr: [u8; 64],
    a_hat: Box<[Poly]>,
    t1_hat: Box<[Poly]>,
}

impl core::fmt::Debug for PreparedMlDsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedMlDsaPublicKey")
            .field("params", &self.params.name)
            .finish_non_exhaustive()
    }
}

impl PreparedMlDsaPublicKey {
    /// Decodes and pre-expands `pk` for `params`, returning `None` if `pk` has the wrong length.
    pub fn new(params: MlDsaParams, pk: &[u8]) -> Option<Self> {
        params.prepare_public_key(pk)
    }

    #[inline]
    pub const fn params(&self) -> MlDsaParams {
        self.params
    }

    #[inline]
    pub const fn tr(&self) -> &[u8; 64] {
        &self.tr
    }

    /// `ML-DSA.Verify(pk, M, σ, ctx)` (Algorithm 3) using this pre-expanded public key.
    #[inline]
    pub fn verify(&self, message: &[u8], context: &[u8], sig: &[u8]) -> bool {
        self.params.verify_prepared(self, message, context, sig)
    }

    /// `ML-DSA.Verify_internal(pk, M', σ)` (Algorithm 8) using this pre-expanded public key.
    #[inline]
    pub fn verify_internal(&self, message_prime: &[u8], sig: &[u8]) -> bool {
        self.params
            .verify_internal_prepared(self, message_prime, sig)
    }

    /// Algorithm 8 starting from an externally computed `μ = H(tr || M', 64)`.
    #[inline]
    pub fn verify_mu(&self, mu: &[u8; 64], sig: &[u8]) -> bool {
        self.params.verify_mu_prepared(self, mu, sig)
    }
}

impl core::fmt::Debug for MlDsaSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MlDsaSecretKey({} bytes, redacted)", self.0.len())
    }
}

/// Why an ML-DSA operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlDsaError {
    /// FIPS 204 limits the context string to 255 bytes.
    ContextTooLong,
    /// The secret key has the wrong length for this parameter set.
    InvalidSecretKeyLength,
    /// The rejection-sampling loop hit its safety cap (probability far below `2^-128`).
    SigningFailed,
}

impl core::fmt::Display for MlDsaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::ContextTooLong => "ML-DSA context string longer than 255 bytes",
            Self::InvalidSecretKeyLength => "ML-DSA secret key has the wrong length",
            Self::SigningFailed => "ML-DSA signing exceeded its iteration limit",
        })
    }
}

impl std::error::Error for MlDsaError {}

// ---------------------------------------------------------------------------------------------
// Parameter sets (FIPS 204 Table 1 and Table 2)
// ---------------------------------------------------------------------------------------------

/// An ML-DSA parameter set. Use the [`ML_DSA_44`], [`ML_DSA_65`] or [`ML_DSA_87`] constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlDsaParams {
    pub name: &'static str,
    pub k: usize,
    pub l: usize,
    pub eta: i32,
    pub tau: usize,
    pub lambda: usize,
    pub gamma1: i32,
    pub gamma2: i32,
    pub omega: usize,
    pub public_key_bytes: usize,
    pub secret_key_bytes: usize,
    pub signature_bytes: usize,
}

pub const ML_DSA_44: MlDsaParams = MlDsaParams {
    name: "ML-DSA-44",
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    lambda: 128,
    gamma1: 1 << 17,
    gamma2: (Q - 1) / 88,
    omega: 80,
    public_key_bytes: 1312,
    secret_key_bytes: 2560,
    signature_bytes: 2420,
};

/// The parameter set Credits uses (NIST security category 3).
pub const ML_DSA_65: MlDsaParams = MlDsaParams {
    name: "ML-DSA-65",
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    lambda: 192,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    omega: 55,
    public_key_bytes: 1952,
    secret_key_bytes: 4032,
    signature_bytes: 3309,
};

pub const ML_DSA_87: MlDsaParams = MlDsaParams {
    name: "ML-DSA-87",
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    lambda: 256,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    omega: 75,
    public_key_bytes: 2592,
    secret_key_bytes: 4896,
    signature_bytes: 4627,
};

/// Bits per packed `t1` coefficient: `bitlen(q - 1) - d`.
const T1_BITS: u32 = 10;

// ---------------------------------------------------------------------------------------------
// Bit packing (FIPS 204 Algorithms 16-19), little-endian bit order
// ---------------------------------------------------------------------------------------------

fn pack_poly(out: &mut Vec<u8>, bits: u32, mut value: impl FnMut(usize) -> u32) {
    let mut acc: u64 = 0;
    let mut filled = 0;
    for i in 0..N {
        acc |= (value(i) as u64) << filled;
        filled += bits;
        while filled >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            filled -= 8;
        }
    }
}

fn unpack_poly(bytes: &[u8], bits: u32) -> [u32; N] {
    let mut out = [0u32; N];
    let mask = (1u64 << bits) - 1;
    let mut acc: u64 = 0;
    let mut filled = 0;
    let mut idx = 0;
    for slot in out.iter_mut() {
        while filled < bits {
            acc |= (bytes[idx] as u64) << filled;
            idx += 1;
            filled += 8;
        }
        *slot = (acc & mask) as u32;
        acc >>= bits;
        filled -= bits;
    }
    out
}

fn shake256_into(parts: &[&[u8]], out: &mut [u8]) {
    let mut x = Shake256::new();
    for p in parts {
        x.update(p);
    }
    x.finalize_xof().squeeze(out);
}

impl MlDsaParams {
    const fn beta(&self) -> i32 {
        self.tau as i32 * self.eta
    }

    const fn c_tilde_bytes(&self) -> usize {
        self.lambda / 4
    }

    const fn eta_bits(&self) -> u32 {
        if self.eta == 2 { 3 } else { 4 }
    }

    const fn z_bits(&self) -> u32 {
        if self.gamma1 == 1 << 17 { 18 } else { 20 }
    }

    const fn w1_bits(&self) -> u32 {
        if self.gamma2 == (Q - 1) / 88 { 6 } else { 4 }
    }

    // ----- Sampling (FIPS 204 §7.3) -----

    /// Algorithm 32 (`ExpandA`) with Algorithm 30 (`RejNTTPoly`). Returns `Â` row-major.
    fn expand_a(&self, rho: &[u8]) -> Vec<Poly> {
        let mut a_hat = Vec::with_capacity(self.k * self.l);
        let mut block = [0u8; Shake128::RATE_BYTES];
        for r in 0..self.k {
            for s in 0..self.l {
                let mut x = Shake128::new();
                x.update(rho).update(&[s as u8, r as u8]);
                let mut reader = x.finalize_xof();
                let mut a = [0i32; N];
                let mut j = 0;
                while j < N {
                    reader.squeeze(&mut block);
                    for c in block.as_chunks::<3>().0 {
                        if j == N {
                            break;
                        }
                        let z = c[0] as i32 | (c[1] as i32) << 8 | ((c[2] & 0x7f) as i32) << 16;
                        if z < Q {
                            a[j] = z;
                            j += 1;
                        }
                    }
                }
                a_hat.push(a);
            }
        }
        a_hat
    }

    /// Algorithm 15 (`CoeffFromHalfByte`), returned as a canonical representative.
    fn coeff_from_half_byte(&self, b: u8) -> Option<i32> {
        match self.eta {
            // `b mod 5` for the secret nibble `b < 15` by multiply-shift (`floor(205·b / 1024)`
            // is `floor(b / 5)` for every `b < 1024`), never by a division the target may run
            // in variable time.
            2 if b < 15 => Some(canonical(2 - (b as i32 - ((205 * b as i32) >> 10) * 5))),
            4 if b < 9 => Some(canonical(4 - b as i32)),
            _ => None,
        }
    }

    /// Algorithm 31 (`RejBoundedPoly`).
    fn rej_bounded_poly(&self, seed: &[u8], nonce: u16) -> Poly {
        let mut x = Shake256::new();
        x.update(seed).update(&nonce.to_le_bytes());
        let mut reader = x.finalize_xof();
        let mut block = [0u8; Shake256::RATE_BYTES];
        let mut a = [0i32; N];
        let mut j = 0;
        while j < N {
            reader.squeeze(&mut block);
            for &z in &block {
                if j == N {
                    break;
                }
                if let Some(v) = self.coeff_from_half_byte(z & 0x0f) {
                    a[j] = v;
                    j += 1;
                }
                if j < N
                    && let Some(v) = self.coeff_from_half_byte(z >> 4)
                {
                    a[j] = v;
                    j += 1;
                }
            }
        }
        block.fill(0);
        black_box(&block);
        a
    }

    /// Algorithm 33 (`ExpandS`).
    fn expand_s(&self, rho_prime: &[u8]) -> (PolyVec, PolyVec) {
        let mut s1 = PolyVec::zero(self.l);
        let mut s2 = PolyVec::zero(self.k);
        for r in 0..self.l {
            s1[r] = self.rej_bounded_poly(rho_prime, r as u16);
        }
        for r in 0..self.k {
            s2[r] = self.rej_bounded_poly(rho_prime, (r + self.l) as u16);
        }
        (s1, s2)
    }

    /// Algorithm 34 (`ExpandMask`).
    fn expand_mask(&self, rho_pp: &[u8], kappa: u16) -> PolyVec {
        let bits = self.z_bits();
        let mut buf = vec![0u8; 32 * bits as usize];
        let mut y = PolyVec::zero(self.l);
        for r in 0..self.l {
            let nonce = kappa + r as u16;
            shake256_into(&[rho_pp, &nonce.to_le_bytes()], &mut buf);
            let v = unpack_poly(&buf, bits);
            for i in 0..N {
                y[r][i] = canonical(self.gamma1 - v[i] as i32);
            }
        }
        buf.fill(0);
        black_box(&buf);
        y
    }

    /// Algorithm 29 (`SampleInBall`).
    fn sample_in_ball(&self, c_tilde: &[u8]) -> Poly {
        let mut x = Shake256::new();
        x.update(c_tilde);
        let mut reader = x.finalize_xof();
        let mut sign_bytes = [0u8; 8];
        reader.squeeze(&mut sign_bytes);
        let signs = u64::from_le_bytes(sign_bytes);
        let mut c = [0i32; N];
        for i in (N - self.tau)..N {
            let mut j = [0u8; 1];
            loop {
                reader.squeeze(&mut j);
                if (j[0] as usize) <= i {
                    break;
                }
            }
            let j = j[0] as usize;
            c[i] = c[j];
            c[j] = if (signs >> (i + self.tau - N)) & 1 == 1 {
                Q - 1
            } else {
                1
            };
        }
        c
    }

    // ----- Rounding (FIPS 204 §7.4) -----

    /// Algorithm 36 (`Decompose`) for canonical `r`: returns `(r1, r0)` with `r0` centered.
    /// Branch-free arithmetic form of the FIPS definition, including the `r - r0 = q - 1`
    /// corner case (checked exhaustively against the definition in the unit tests).
    #[inline(always)]
    fn decompose(&self, r: i32) -> (i32, i32) {
        let mut r1 = (r + 127) >> 7;
        if self.gamma2 == (Q - 1) / 32 {
            r1 = (r1 * 1025 + (1 << 21)) >> 22;
            r1 &= 15;
        } else {
            r1 = (r1 * 11275 + (1 << 23)) >> 24;
            r1 ^= ((43 - r1) >> 31) & r1;
        }
        let mut r0 = r - r1 * 2 * self.gamma2;
        r0 -= (((Q - 1) / 2 - r0) >> 31) & Q;
        (r1, r0)
    }

    #[inline(always)]
    fn high_bits(&self, r: i32) -> i32 {
        self.decompose(r).0
    }

    /// Algorithm 40 (`UseHint`). Only used on public data during verification.
    fn use_hint(&self, h: u8, r: i32) -> i32 {
        let m = (Q - 1) / (2 * self.gamma2);
        let (r1, r0) = self.decompose(r);
        if h == 0 {
            r1
        } else if r0 > 0 {
            (r1 + 1) % m
        } else {
            (r1 - 1 + m) % m
        }
    }

    // ----- Encodings (FIPS 204 §7.2) -----

    fn w1_encode(&self, w1: &[Poly]) -> Vec<u8> {
        let bits = self.w1_bits();
        let mut out = Vec::with_capacity(self.k * 32 * bits as usize);
        for p in w1 {
            pack_poly(&mut out, bits, |i| p[i] as u32);
        }
        out
    }

    /// Algorithm 22 (`pkEncode`).
    fn pk_encode(&self, rho: &[u8], t1: &[Poly]) -> Vec<u8> {
        let mut pk = Vec::with_capacity(self.public_key_bytes);
        pk.extend_from_slice(rho);
        for p in t1 {
            pack_poly(&mut pk, T1_BITS, |i| p[i] as u32);
        }
        pk
    }

    /// Algorithm 23 (`pkDecode`). Caller checks the length.
    fn pk_decode<'a>(&self, pk: &'a [u8]) -> (&'a [u8], Vec<Poly>) {
        let chunk = 32 * T1_BITS as usize;
        let t1 = (0..self.k)
            .map(|i| {
                let v = unpack_poly(&pk[32 + i * chunk..32 + (i + 1) * chunk], T1_BITS);
                core::array::from_fn(|j| v[j] as i32)
            })
            .collect();
        (&pk[..32], t1)
    }

    /// Algorithm 24 (`skEncode`).
    fn sk_encode(
        &self,
        rho: &[u8],
        key: &[u8],
        tr: &[u8],
        s1: &[Poly],
        s2: &[Poly],
        t0: &[Poly],
    ) -> MlDsaSecretKey {
        let mut sk = Vec::with_capacity(self.secret_key_bytes);
        sk.extend_from_slice(rho);
        sk.extend_from_slice(key);
        sk.extend_from_slice(tr);
        let eta_bits = self.eta_bits();
        for p in s1.iter().chain(s2) {
            pack_poly(&mut sk, eta_bits, |i| (self.eta - centered(p[i])) as u32);
        }
        for p in t0 {
            pack_poly(&mut sk, D, |i| ((1 << (D - 1)) - centered(p[i])) as u32);
        }
        MlDsaSecretKey(sk)
    }

    /// Algorithm 25 (`skDecode`) for the polynomial parts. Caller checks the length.
    fn sk_decode_polys(&self, sk: &[u8]) -> (PolyVec, PolyVec, PolyVec) {
        let eta_bits = self.eta_bits();
        let eta_chunk = 32 * eta_bits as usize;
        let t0_chunk = 32 * D as usize;
        let mut offset = 128;
        let mut take_eta = |count: usize| {
            let mut out = PolyVec::zero(count);
            for p in out.iter_mut() {
                let mut v = unpack_poly(&sk[offset..offset + eta_chunk], eta_bits);
                for i in 0..N {
                    p[i] = canonical(self.eta - v[i] as i32);
                }
                v.fill(0);
                black_box(&v);
                offset += eta_chunk;
            }
            out
        };
        let s1 = take_eta(self.l);
        let s2 = take_eta(self.k);
        let mut offset = 128 + (self.l + self.k) * eta_chunk;
        let mut t0 = PolyVec::zero(self.k);
        for p in t0.iter_mut() {
            let v = unpack_poly(&sk[offset..offset + t0_chunk], D);
            for i in 0..N {
                p[i] = canonical((1 << (D - 1)) - v[i] as i32);
            }
            offset += t0_chunk;
        }
        (s1, s2, t0)
    }

    /// Algorithm 26 (`sigEncode`) with Algorithm 20 (`HintBitPack`).
    fn sig_encode(&self, c_tilde: &[u8], z: &[Poly], h: &[[u8; N]]) -> Vec<u8> {
        let mut sig = Vec::with_capacity(self.signature_bytes);
        sig.extend_from_slice(c_tilde);
        let bits = self.z_bits();
        for p in z {
            pack_poly(&mut sig, bits, |i| (self.gamma1 - centered(p[i])) as u32);
        }
        let mut hint = vec![0u8; self.omega + self.k];
        let mut index = 0;
        for (i, row) in h.iter().enumerate() {
            for (j, &bit) in row.iter().enumerate() {
                if bit != 0 {
                    hint[index] = j as u8;
                    index += 1;
                }
            }
            hint[self.omega + i] = index as u8;
        }
        sig.extend_from_slice(&hint);
        sig
    }

    /// Algorithm 27 (`sigDecode`) with Algorithm 21 (`HintBitUnpack`). Caller checks the
    /// length. Returns `None` for a malformed hint.
    #[allow(clippy::type_complexity)]
    fn sig_decode<'a>(&self, sig: &'a [u8]) -> Option<(&'a [u8], Vec<Poly>, Vec<[u8; N]>)> {
        let ct = self.c_tilde_bytes();
        let bits = self.z_bits();
        let chunk = 32 * bits as usize;
        let z = (0..self.l)
            .map(|i| {
                let v = unpack_poly(&sig[ct + i * chunk..ct + (i + 1) * chunk], bits);
                core::array::from_fn(|j| canonical(self.gamma1 - v[j] as i32))
            })
            .collect();
        let y = &sig[ct + self.l * chunk..];
        let mut h = vec![[0u8; N]; self.k];
        let mut index = 0usize;
        for (i, row) in h.iter_mut().enumerate() {
            let end = y[self.omega + i] as usize;
            if end < index || end > self.omega {
                return None;
            }
            let first = index;
            while index < end {
                if index > first && y[index - 1] >= y[index] {
                    return None;
                }
                row[y[index] as usize] = 1;
                index += 1;
            }
        }
        if y[index..self.omega].iter().any(|&b| b != 0) {
            return None;
        }
        Some((&sig[..ct], z, h))
    }

    /// `Â ∘ v̂`, a `k`-vector in the NTT domain.
    fn mat_mul(&self, a_hat: &[Poly], v_hat: &[Poly]) -> PolyVec {
        let mut out = PolyVec::zero(self.k);
        for r in 0..self.k {
            for s in 0..self.l {
                let a = &a_hat[r * self.l + s];
                let v = &v_hat[s];
                for i in 0..N {
                    out[r][i] = add_q(out[r][i], mul_q(a[i], v[i]));
                }
            }
        }
        out
    }

    // ----- Algorithms 6, 7 and 8 -----

    /// `ML-DSA.KeyGen_internal(ξ)` (Algorithm 6). `xi` must come from a cryptographically
    /// secure random number generator. Returns `(public_key, secret_key)`.
    pub fn keygen_internal(&self, xi: &[u8; 32]) -> (Vec<u8>, MlDsaSecretKey) {
        let mut seeds = SecretBytes([0u8; 128]);
        shake256_into(&[xi, &[self.k as u8, self.l as u8]], &mut seeds.0);
        let (rho, rest) = seeds.0.split_at(32);
        let (rho_prime, key) = rest.split_at(64);

        let a_hat = self.expand_a(rho);
        let (s1, s2) = self.expand_s(rho_prime);
        let mut t = self.mat_mul(&a_hat, &s1.ntt());
        let mut t1 = vec![[0i32; N]; self.k];
        let mut t0 = PolyVec::zero(self.k);
        for r in 0..self.k {
            inv_ntt(&mut t[r]);
            for i in 0..N {
                let v = add_q(t[r][i], s2[r][i]);
                // Algorithm 35 (`Power2Round`).
                let hi = (v + (1 << (D - 1)) - 1) >> D;
                t1[r][i] = hi;
                t0[r][i] = canonical(v - (hi << D));
            }
        }
        let pk = self.pk_encode(rho, &t1);
        let mut tr = [0u8; 64];
        shake256_into(&[&pk], &mut tr);
        let sk = self.sk_encode(rho, key, &tr, &s1, &s2, &t0);
        (pk, sk)
    }

    /// `ML-DSA.Sign_internal(sk, M', rnd)` (Algorithm 7) on a pre-formatted message `M'`.
    /// `rnd` is 32 fresh random bytes (hedged signing), or all zeros for the deterministic
    /// variant.
    pub fn sign_internal(
        &self,
        sk: &[u8],
        message_prime: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Vec<u8>, MlDsaError> {
        if sk.len() != self.secret_key_bytes {
            return Err(MlDsaError::InvalidSecretKeyLength);
        }
        let mut mu = [0u8; 64];
        shake256_into(&[&sk[64..128], message_prime], &mut mu);
        self.sign_mu(sk, &mu, rnd)
    }

    /// Algorithm 7 starting from an externally computed message representative
    /// `μ = H(tr || M', 64)`.
    pub fn sign_mu(&self, sk: &[u8], mu: &[u8; 64], rnd: &[u8; 32]) -> Result<Vec<u8>, MlDsaError> {
        if sk.len() != self.secret_key_bytes {
            return Err(MlDsaError::InvalidSecretKeyLength);
        }
        let rho = &sk[..32];
        let key = &sk[32..64];
        let (s1, s2, t0) = self.sk_decode_polys(sk);
        let (s1_hat, s2_hat, t0_hat) = (s1.ntt(), s2.ntt(), t0.ntt());
        drop((s1, s2, t0));
        let a_hat = self.expand_a(rho);

        let mut rho_pp = SecretBytes([0u8; 64]);
        shake256_into(&[key, rnd, mu], &mut rho_pp.0);

        let gamma1_bound = self.gamma1 - self.beta();
        let gamma2_bound = self.gamma2 - self.beta();
        let mut kappa: usize = 0;
        loop {
            // `IntegerToBytes(κ + r, 2)` must not wrap.
            if kappa + self.l > u16::MAX as usize {
                return Err(MlDsaError::SigningFailed);
            }
            let y = self.expand_mask(&rho_pp.0, kappa as u16);
            kappa += self.l;

            let mut w = self.mat_mul(&a_hat, &y.ntt());
            let mut w1 = vec![[0i32; N]; self.k];
            for r in 0..self.k {
                inv_ntt(&mut w[r]);
                for i in 0..N {
                    w1[r][i] = self.high_bits(w[r][i]);
                }
            }
            let mut c_tilde = vec![0u8; self.c_tilde_bytes()];
            shake256_into(&[mu, &self.w1_encode(&w1)], &mut c_tilde);
            let mut c_hat = self.sample_in_ball(&c_tilde);
            ntt(&mut c_hat);

            let mut z = PolyVec::zero(self.l);
            for s in 0..self.l {
                let mut cs1 = pointwise(&c_hat, &s1_hat[s]);
                inv_ntt(&mut cs1);
                for i in 0..N {
                    z[s][i] = add_q(y[s][i], cs1[i]);
                }
            }
            if exceeds(&z, gamma1_bound) {
                continue;
            }

            // r = w - <<cs2>>; its low bits must stay below γ2 - β (branchless across all coeffs).
            let mut r_vec = PolyVec::zero(self.k);
            let low_limit = gamma2_bound - 1;
            let mut low_bad = 0u8;
            for r in 0..self.k {
                let mut cs2 = pointwise(&c_hat, &s2_hat[r]);
                inv_ntt(&mut cs2);
                for i in 0..N {
                    let v = sub_q(w[r][i], cs2[i]);
                    r_vec[r][i] = v;
                    let r0 = self.decompose(v).1;
                    let mask = r0 >> 31;
                    let abs_r0 = (r0 ^ mask) - mask;
                    low_bad |= (((low_limit - abs_r0) >> 31) as u8) & 1;
                }
            }
            if black_box(low_bad) != 0 {
                continue;
            }

            let mut ct0 = PolyVec::zero(self.k);
            for r in 0..self.k {
                ct0[r] = pointwise(&c_hat, &t0_hat[r]);
                inv_ntt(&mut ct0[r]);
            }
            if exceeds(&ct0, self.gamma2) {
                continue;
            }

            // MakeHint(-<<ct0>>, w - <<cs2>> + <<ct0>>) = HighBits(r + ct0) != HighBits(r).
            let mut h = vec![[0u8; N]; self.k];
            let mut ones = 0usize;
            for r in 0..self.k {
                for i in 0..N {
                    let a = self.high_bits(r_vec[r][i]);
                    let b = self.high_bits(add_q(r_vec[r][i], ct0[r][i]));
                    let bit = (a != b) as u8;
                    h[r][i] = bit;
                    ones += bit as usize;
                }
            }
            if ones > self.omega {
                continue;
            }
            return Ok(self.sig_encode(&c_tilde, &z, &h));
        }
    }

    /// `ML-DSA.Verify_internal(pk, M', σ)` (Algorithm 8) on a pre-formatted message `M'`.
    pub fn verify_internal(&self, pk: &[u8], message_prime: &[u8], sig: &[u8]) -> bool {
        if pk.len() != self.public_key_bytes {
            return false;
        }
        let mut tr = [0u8; 64];
        shake256_into(&[pk], &mut tr);
        let mut mu = [0u8; 64];
        shake256_into(&[&tr, message_prime], &mut mu);
        self.verify_mu(pk, &mu, sig)
    }

    /// Algorithm 8 with an externally computed message representative `μ`.
    pub fn verify_mu(&self, pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> bool {
        if pk.len() != self.public_key_bytes || sig.len() != self.signature_bytes {
            return false;
        }
        let (rho, t1) = self.pk_decode(pk);
        let Some((c_tilde, z, h)) = self.sig_decode(sig) else {
            return false;
        };
        if exceeds(&z, self.gamma1 - self.beta()) {
            return false;
        }
        let a_hat = self.expand_a(rho);
        let mut c_hat = self.sample_in_ball(c_tilde);
        ntt(&mut c_hat);
        let mut z_hat = z;
        z_hat.iter_mut().for_each(ntt);
        let mut w = self.mat_mul(&a_hat, &z_hat);
        let mut w1 = vec![[0i32; N]; self.k];
        for r in 0..self.k {
            let mut t1_hat: Poly = core::array::from_fn(|i| t1[r][i] << D);
            ntt(&mut t1_hat);
            for i in 0..N {
                w[r][i] = sub_q(w[r][i], mul_q(c_hat[i], t1_hat[i]));
            }
            inv_ntt(&mut w[r]);
            for i in 0..N {
                w1[r][i] = self.use_hint(h[r][i], w[r][i]);
            }
        }
        let mut c_tilde_check = vec![0u8; self.c_tilde_bytes()];
        shake256_into(&[mu, &self.w1_encode(&w1)], &mut c_tilde_check);
        crate::ct_eq_slice(&c_tilde_check, c_tilde)
    }

    /// Pre-expands `pk` into a [`PreparedMlDsaPublicKey`] caching `tr`, `Â`, and `NTT(t₁ · 2^d)`.
    pub fn prepare_public_key(&self, pk: &[u8]) -> Option<PreparedMlDsaPublicKey> {
        if pk.len() != self.public_key_bytes {
            return None;
        }
        let mut tr = [0u8; 64];
        shake256_into(&[pk], &mut tr);
        let (rho, t1) = self.pk_decode(pk);
        let a_hat = self.expand_a(rho).into_boxed_slice();
        let t1_hat: Vec<Poly> = (0..self.k)
            .map(|r| {
                let mut p: Poly = core::array::from_fn(|i| t1[r][i] << D);
                ntt(&mut p);
                p
            })
            .collect();
        Some(PreparedMlDsaPublicKey {
            params: *self,
            tr,
            a_hat,
            t1_hat: t1_hat.into_boxed_slice(),
        })
    }

    /// `ML-DSA.Verify_internal(pk, M', σ)` (Algorithm 8) using a [`PreparedMlDsaPublicKey`].
    pub fn verify_internal_prepared(
        &self,
        prepared: &PreparedMlDsaPublicKey,
        message_prime: &[u8],
        sig: &[u8],
    ) -> bool {
        if &prepared.params != self {
            return false;
        }
        let mut mu = [0u8; 64];
        shake256_into(&[&prepared.tr, message_prime], &mut mu);
        self.verify_mu_prepared(prepared, &mu, sig)
    }

    /// Algorithm 8 starting from `μ` using a [`PreparedMlDsaPublicKey`].
    pub fn verify_mu_prepared(
        &self,
        prepared: &PreparedMlDsaPublicKey,
        mu: &[u8; 64],
        sig: &[u8],
    ) -> bool {
        if &prepared.params != self || sig.len() != self.signature_bytes {
            return false;
        }
        let Some((c_tilde, z, h)) = self.sig_decode(sig) else {
            return false;
        };
        if exceeds(&z, self.gamma1 - self.beta()) {
            return false;
        }
        let mut c_hat = self.sample_in_ball(c_tilde);
        ntt(&mut c_hat);
        let mut z_hat = z;
        z_hat.iter_mut().for_each(ntt);
        let mut w = self.mat_mul(&prepared.a_hat, &z_hat);
        let mut w1 = vec![[0i32; N]; self.k];
        for r in 0..self.k {
            let t1_hat = &prepared.t1_hat[r];
            for i in 0..N {
                w[r][i] = sub_q(w[r][i], mul_q(c_hat[i], t1_hat[i]));
            }
            inv_ntt(&mut w[r]);
            for i in 0..N {
                w1[r][i] = self.use_hint(h[r][i], w[r][i]);
            }
        }
        let mut c_tilde_check = vec![0u8; self.c_tilde_bytes()];
        shake256_into(&[mu, &self.w1_encode(&w1)], &mut c_tilde_check);
        crate::ct_eq_slice(&c_tilde_check, c_tilde)
    }

    /// `ML-DSA.Verify(pk, M, σ, ctx)` (Algorithm 3) using a [`PreparedMlDsaPublicKey`].
    pub fn verify_prepared(
        &self,
        prepared: &PreparedMlDsaPublicKey,
        message: &[u8],
        context: &[u8],
        sig: &[u8],
    ) -> bool {
        if context.len() > 255 || &prepared.params != self {
            return false;
        }
        let mut mu = [0u8; 64];
        shake256_into(
            &[&prepared.tr, &[0, context.len() as u8], context, message],
            &mut mu,
        );
        self.verify_mu_prepared(prepared, &mu, sig)
    }

    // ----- Algorithms 2 and 3: pure ML-DSA with a context string -----

    /// `ML-DSA.Sign(sk, M, ctx)` (Algorithm 2). `context` (at most 255 bytes) separates
    /// different uses of the same key. `rnd` is 32 fresh random bytes (hedged signing,
    /// recommended), or all zeros for the deterministic variant.
    pub fn sign(
        &self,
        sk: &[u8],
        message: &[u8],
        context: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Vec<u8>, MlDsaError> {
        if context.len() > 255 {
            return Err(MlDsaError::ContextTooLong);
        }
        if sk.len() != self.secret_key_bytes {
            return Err(MlDsaError::InvalidSecretKeyLength);
        }
        let mut mu = [0u8; 64];
        shake256_into(
            &[&sk[64..128], &[0, context.len() as u8], context, message],
            &mut mu,
        );
        self.sign_mu(sk, &mu, rnd)
    }

    /// `ML-DSA.Verify(pk, M, σ, ctx)` (Algorithm 3).
    pub fn verify(&self, pk: &[u8], message: &[u8], context: &[u8], sig: &[u8]) -> bool {
        if context.len() > 255 || pk.len() != self.public_key_bytes {
            return false;
        }
        let mut tr = [0u8; 64];
        shake256_into(&[pk], &mut tr);
        let mut mu = [0u8; 64];
        shake256_into(&[&tr, &[0, context.len() as u8], context, message], &mut mu);
        self.verify_mu(pk, &mu, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [MlDsaParams; 3] = [ML_DSA_44, ML_DSA_65, ML_DSA_87];

    /// `reduce_q` and `mul_q` against the `%` definition: exhaustively for every `x < 2^27`
    /// (all three folds and the final subtraction take every path there), for `a · (q - 1)`
    /// with every `a < q`, at the edges, and for millions of pseudo-random products.
    #[test]
    fn mul_q_matches_the_remainder_definition() {
        let q = Q as u64;
        for x in 0..(1u64 << 27) {
            assert_eq!(reduce_q(x) as u64, x % q, "reduce_q({x})");
        }
        for a in 0..Q {
            assert_eq!(mul_q(a, Q - 1) as u64, (a as u64 * (q - 1)) % q, "a={a}");
        }
        let edges = [0, 1, 2, 8191, 8192, (1 << 22), (1 << 23) - 1, Q - 2, Q - 1];
        for &a in &edges {
            for &b in &edges {
                assert_eq!(mul_q(a, b) as u64, (a as u64 * b as u64) % q, "{a}·{b}");
            }
        }
        assert_eq!(reduce_q((q - 1) * (q - 1)) as u64, ((q - 1) * (q - 1)) % q);
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..8_000_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let a = ((state & 0xffff_ffff) % q) as i32;
            let b = ((state >> 32) % q) as i32;
            assert_eq!(mul_q(a, b) as u64, (a as u64 * b as u64) % q, "{a}·{b}");
        }
    }

    /// The branch-free `b mod 5` in `coeff_from_half_byte` agrees with `%` on every nibble.
    #[test]
    fn half_byte_coefficients_match_the_definition() {
        for b in 0u8..16 {
            let want = if b < 15 {
                Some(canonical(2 - (b % 5) as i32))
            } else {
                None
            };
            assert_eq!(ML_DSA_44.coeff_from_half_byte(b), want, "eta=2, b={b}");
            assert_eq!(ML_DSA_87.coeff_from_half_byte(b), want, "eta=2, b={b}");
        }
    }

    #[test]
    fn ntt_constants_match_fips204() {
        assert_eq!(pow_mod_q(ZETA, 256), (Q - 1) as i64, "ζ^256 = -1");
        assert_eq!(pow_mod_q(ZETA, 512), 1, "ζ^512 = 1");
        assert_eq!(ZETAS[1], 4_808_194, "FIPS 204 Appendix B zetas[1]");
        assert_eq!(mul_q(N_INV, 256), 1, "256^-1 mod q");
        let mut p: Poly = core::array::from_fn(|i| (i as i32 * 7919 + 13) % Q);
        let original = p;
        ntt(&mut p);
        inv_ntt(&mut p);
        assert_eq!(p, original, "NTT round trip");
    }

    #[test]
    fn encoded_sizes_match_fips204_table2() {
        for p in ALL {
            let pk = 32 + 32 * p.k * T1_BITS as usize;
            let sk = 128 + 32 * ((p.k + p.l) * p.eta_bits() as usize + D as usize * p.k);
            let sig = p.c_tilde_bytes() + p.l * 32 * p.z_bits() as usize + p.omega + p.k;
            assert_eq!(
                (pk, sk, sig),
                (p.public_key_bytes, p.secret_key_bytes, p.signature_bytes),
                "{}",
                p.name
            );
            // bitlen(2η), 1 + bitlen(γ1 - 1), bitlen((q-1)/(2γ2) - 1)
            assert_eq!(p.eta_bits(), 32 - (2 * p.eta as u32).leading_zeros());
            assert_eq!(p.z_bits(), 1 + 32 - ((p.gamma1 - 1) as u32).leading_zeros());
            let m = ((Q - 1) / (2 * p.gamma2) - 1) as u32;
            assert_eq!(p.w1_bits(), 32 - m.leading_zeros());
        }
    }

    /// FIPS 204 `r mod± α`: the representative in `(-α/2, α/2]`.
    fn mod_pm(r: i64, alpha: i64) -> i64 {
        let m = r.rem_euclid(alpha);
        if m > alpha / 2 { m - alpha } else { m }
    }

    #[test]
    fn branch_free_decompose_matches_fips204_definition_for_every_input() {
        for p in [ML_DSA_44, ML_DSA_65] {
            let two_g2 = 2 * p.gamma2 as i64;
            for r in 0..Q {
                // Algorithm 36, literally.
                let r0 = mod_pm(r as i64, two_g2);
                let (want1, want0) = if r as i64 - r0 == (Q - 1) as i64 {
                    (0, r0 - 1)
                } else {
                    ((r as i64 - r0) / two_g2, r0)
                };
                assert_eq!(
                    p.decompose(r),
                    (want1 as i32, want0 as i32),
                    "{} r={r}",
                    p.name
                );
            }
        }
    }

    #[test]
    fn branch_free_power2round_and_centering_match_definitions() {
        for r in 0..Q {
            let r0 = mod_pm(r as i64, 1 << D);
            let hi = (r + (1 << (D - 1)) - 1) >> D;
            assert_eq!(hi as i64, (r as i64 - r0) >> D, "r={r}");
            assert_eq!((r - (hi << D)) as i64, r0, "r={r}");
            assert_eq!(centered(r) as i64, mod_pm(r as i64, Q as i64), "r={r}");
            assert_eq!(canonical(centered(r)), r, "r={r}");
        }
    }

    #[test]
    fn sample_in_ball_has_exactly_tau_signed_ones() {
        for p in ALL {
            let c = p.sample_in_ball(&[0x5a; 64][..p.c_tilde_bytes()]);
            let nonzero: Vec<i32> = c.iter().copied().filter(|&x| x != 0).collect();
            assert_eq!(nonzero.len(), p.tau, "{}", p.name);
            assert!(nonzero.iter().all(|&x| x == 1 || x == Q - 1));
        }
    }

    #[test]
    fn sign_verify_round_trip_and_rejections() {
        for p in ALL {
            let (pk, sk) = p.keygen_internal(&[0x11; 32]);
            assert_eq!(pk.len(), p.public_key_bytes);
            assert_eq!(sk.as_bytes().len(), p.secret_key_bytes);

            let msg = b"Credits hybrid account spend";
            let ctx = b"XCR.ACCOUNT.V1";
            let sig = p.sign(sk.as_bytes(), msg, ctx, &[0x22; 32]).unwrap();
            assert_eq!(sig.len(), p.signature_bytes);
            assert!(p.verify(&pk, msg, ctx, &sig), "{}", p.name);

            assert!(!p.verify(&pk, b"Credits hybrid account spenD", ctx, &sig));
            assert!(!p.verify(&pk, msg, b"XCR.ACCOUNT.V2", &sig));
            assert!(!p.verify(&pk, msg, ctx, &sig[..sig.len() - 1]));
            let mut bad = sig.clone();
            bad[5] ^= 1;
            assert!(!p.verify(&pk, msg, ctx, &bad));
            let (other_pk, _) = p.keygen_internal(&[0x12; 32]);
            assert!(!p.verify(&other_pk, msg, ctx, &sig));

            // Deterministic signing repeats; hedged signing with a different rnd doesn't.
            let d1 = p.sign(sk.as_bytes(), msg, ctx, &[0; 32]).unwrap();
            let d2 = p.sign(sk.as_bytes(), msg, ctx, &[0; 32]).unwrap();
            assert_eq!(d1, d2);
            assert_ne!(d1, sig);
            assert!(p.verify(&pk, msg, ctx, &d1));

            assert_eq!(
                p.sign(sk.as_bytes(), msg, &[0; 256], &[0; 32]),
                Err(MlDsaError::ContextTooLong)
            );
            assert_eq!(
                p.sign(&sk.as_bytes()[1..], msg, ctx, &[0; 32]),
                Err(MlDsaError::InvalidSecretKeyLength)
            );

            // PreparedMlDsaPublicKey matches plain verify on valid and invalid inputs:
            let prepared = p.prepare_public_key(&pk).expect("prepare ML-DSA pk");
            assert!(p.prepare_public_key(&pk[..pk.len() - 1]).is_none());
            assert_eq!(prepared.params(), p);
            assert!(prepared.verify(msg, ctx, &sig));
            assert!(prepared.verify(msg, ctx, &d1));
            assert!(!prepared.verify(b"Credits hybrid account spenD", ctx, &sig));
            assert!(!prepared.verify(msg, b"XCR.ACCOUNT.V2", &sig));
            assert!(!prepared.verify(msg, &[0; 256], &sig));
            assert!(!prepared.verify(msg, ctx, &bad));
            let other_prep = p.prepare_public_key(&other_pk).unwrap();
            assert!(!other_prep.verify(msg, ctx, &sig));
        }
    }

    #[test]
    fn branchless_exceeds_detects_exact_boundary_at_every_position() {
        let bound = 1_000;
        let mut polys = [[0i32; N]; 2];
        assert!(!exceeds(&polys, bound));
        polys[0][0] = bound - 1;
        polys[1][N - 1] = Q - (bound - 1);
        assert!(!exceeds(&polys, bound));

        for pos in [0usize, 1, 127, 255] {
            let mut p1 = polys;
            p1[0][pos] = bound;
            assert!(exceeds(&p1, bound));
            let mut p2 = polys;
            p2[1][pos] = Q - bound;
            assert!(exceeds(&p2, bound));
        }
    }
}
