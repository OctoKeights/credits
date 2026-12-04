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

//! **FIPS 203 ML-KEM** (Module-Lattice-Based Key-Encapsulation Mechanism), from scratch in safe
//! Rust with no dependencies (`docs/QUANTUM_READINESS.md` item 8).
//!
//! - All three parameter sets: [`ML_KEM_512`], [`ML_KEM_768`] (used by Credits) and
//!   [`ML_KEM_1024`]. They share every code path, so testing all three checks more of it.
//! - Checked against the official NIST ACVP vectors (`tests/fips203_nist_vectors.rs`).
//! - The internal (`_internal`, FIPS 203 Algorithms 16-18) functions take their randomness as
//!   arguments so they can be tested against fixed inputs; [`MlKemParams::keygen`] and
//!   [`MlKemParams::encapsulate`] draw it from the operating system.
//! - Side channels: arithmetic on secret values is branch-free (Barrett reduction, masked
//!   conditional subtraction, multiply-shift compression), decapsulation's implicit-rejection
//!   choice is a constant-time select, and secret polynomials and keys are wiped on drop. Matrix
//!   sampling uses rejection on *public* data, which FIPS 203 allows to be variable-time.

use crate::keccak::{Sha3_256, Sha3_512, Shake128, Shake256};
use crate::{ct_eq_slice, os_random_32};

const N: usize = 256;
const Q: u32 = 3_329;

/// One ML-KEM parameter set (FIPS 203 Table 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlKemParams {
    pub name: &'static str,
    pub k: usize,
    pub eta1: usize,
    pub eta2: usize,
    pub du: u32,
    pub dv: u32,
    /// Encapsulation (public) key length.
    pub encapsulation_key_bytes: usize,
    /// Decapsulation (secret) key length.
    pub decapsulation_key_bytes: usize,
    pub ciphertext_bytes: usize,
}

const fn params(name: &'static str, k: usize, eta1: usize, du: u32, dv: u32) -> MlKemParams {
    MlKemParams {
        name,
        k,
        eta1,
        eta2: 2,
        du,
        dv,
        encapsulation_key_bytes: 384 * k + 32,
        decapsulation_key_bytes: 768 * k + 96,
        ciphertext_bytes: 32 * (du as usize * k + dv as usize),
    }
}

pub const ML_KEM_512: MlKemParams = params("ML-KEM-512", 2, 3, 10, 4);
pub const ML_KEM_768: MlKemParams = params("ML-KEM-768", 3, 2, 10, 4);
pub const ML_KEM_1024: MlKemParams = params("ML-KEM-1024", 4, 2, 11, 5);

/// Shared secret length for every parameter set.
pub const ML_KEM_SHARED_SECRET_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlKemError {
    /// Wrong-length key or ciphertext.
    InvalidLength,
    /// Encapsulation key fails the FIPS 203 §7.2 modulus check.
    InvalidEncapsulationKey,
    /// Decapsulation key fails the FIPS 203 §7.3 hash check.
    InvalidDecapsulationKey,
}

impl core::fmt::Display for MlKemError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "ML-KEM key or ciphertext has the wrong length",
            Self::InvalidEncapsulationKey => "ML-KEM encapsulation key fails the modulus check",
            Self::InvalidDecapsulationKey => "ML-KEM decapsulation key fails the hash check",
        })
    }
}

impl std::error::Error for MlKemError {}

/// An ML-KEM decapsulation key, wiped on drop.
#[derive(Clone)]
pub struct MlKemDecapsulationKey(Vec<u8>);

impl MlKemDecapsulationKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl Drop for MlKemDecapsulationKey {
    fn drop(&mut self) {
        crate::zeroize_bytes(&mut self.0);
    }
}

impl core::fmt::Debug for MlKemDecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MlKemDecapsulationKey({} bytes, redacted)", self.0.len())
    }
}

// ---------------------------------------------------------------------------------------------
// Field arithmetic mod q = 3329 (branch-free)
// ---------------------------------------------------------------------------------------------

/// `x mod q` for `x < 2^24` by Barrett reduction and a masked conditional subtraction.
#[inline]
const fn reduce(x: u32) -> u16 {
    // floor(2^32 / q) = 1_290_167. The quotient estimate is low by at most 1.
    let t = ((x as u64 * 1_290_167) >> 32) as u32;
    let r = x - t * Q; // r < 2q
    csub_q(r) as u16
}

/// `r - q` if `r >= q`, else `r`, for `r < 2q`, without branching.
#[inline]
const fn csub_q(r: u32) -> u32 {
    let d = r.wrapping_sub(Q);
    // All ones when r < q. `black_box` hides that the mask is 0 or all ones: without it LLVM
    // sees a select, and on x86 its cmov converter turned it into a data-dependent branch in
    // `ntt`, `ntt_inverse` and `dot_ntt` (found by `xcr-bench-fuzz`'s `ct_timing` harness).
    let keep_r = core::hint::black_box(0u32.wrapping_sub(d >> 31));
    (d & !keep_r) | (r & keep_r)
}

#[inline]
const fn add(a: u16, b: u16) -> u16 {
    csub_q(a as u32 + b as u32) as u16
}

#[inline]
const fn sub(a: u16, b: u16) -> u16 {
    csub_q(a as u32 + Q - b as u32) as u16
}

#[inline]
const fn mul(a: u16, b: u16) -> u16 {
    reduce(a as u32 * b as u32)
}

// ---------------------------------------------------------------------------------------------
// NTT tables: zeta = 17, ZETAS[i] = 17^BitRev7(i), GAMMAS[i] = 17^(2·BitRev7(i)+1)
// ---------------------------------------------------------------------------------------------

const fn pow_mod(mut base: u32, mut exp: u32) -> u32 {
    let mut acc = 1u32;
    base %= Q;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = acc * base % Q;
        }
        base = base * base % Q;
        exp >>= 1;
    }
    acc
}

const fn bitrev7(i: u32) -> u32 {
    let mut r = 0;
    let mut b = 0;
    while b < 7 {
        r |= ((i >> b) & 1) << (6 - b);
        b += 1;
    }
    r
}

const ZETAS: [u16; 128] = {
    let mut t = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = pow_mod(17, bitrev7(i as u32)) as u16;
        i += 1;
    }
    t
};

const GAMMAS: [u16; 128] = {
    let mut t = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = pow_mod(17, 2 * bitrev7(i as u32) + 1) as u16;
        i += 1;
    }
    t
};

/// `128^-1 mod q`, the final scaling of the inverse NTT.
const N_INV: u16 = 3_303;

type Poly = [u16; N];

/// Polynomial vector whose contents are wiped on drop (used for secrets).
#[derive(Clone)]
struct SecretPolys(Vec<Poly>);

impl Drop for SecretPolys {
    fn drop(&mut self) {
        for p in &mut self.0 {
            for c in p.iter_mut() {
                *c = 0;
            }
            core::hint::black_box(p);
        }
        core::hint::black_box(&mut self.0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Clone)]
struct SecretSeed32([u8; 32]);

impl Drop for SecretSeed32 {
    fn drop(&mut self) {
        crate::zeroize_bytes(&mut self.0);
    }
}

/// Pre-expanded ML-KEM decapsulation key caching `s_hat`, `t_hat`, the transposed NTT matrix
/// `Â^T`, `H(ek)`, and implicit-rejection secret `z` (wiped on drop), avoiding `Sha3_256(ek)`
/// and `k × k` `Shake128` matrix sampling on every decapsulation (~65% faster stealth scanning).
#[derive(Clone)]
pub struct PreparedMlKemDecapsKey {
    params: MlKemParams,
    s_hat: SecretPolys,
    t_hat: Box<[Poly]>,
    a_hat_t: Box<[Poly]>,
    h_ek: [u8; 32],
    z: SecretSeed32,
}

impl core::fmt::Debug for PreparedMlKemDecapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedMlKemDecapsKey")
            .field("params", &self.params.name)
            .finish_non_exhaustive()
    }
}

impl PreparedMlKemDecapsKey {
    pub fn new(params: MlKemParams, dk: &MlKemDecapsulationKey) -> Result<Self, MlKemError> {
        params.prepare_decapsulation_key(dk)
    }

    #[inline]
    pub const fn params(&self) -> MlKemParams {
        self.params
    }

    #[inline]
    pub fn decapsulate(&self, c: &[u8]) -> Result<[u8; 32], MlKemError> {
        self.params.decapsulate_prepared(self, c)
    }
}

/// FIPS 203 Algorithm 9.
fn ntt(f: &mut Poly) {
    let mut i = 1;
    let mut len = 128;
    while len >= 2 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = mul(zeta, f[j + len]);
                f[j + len] = sub(f[j], t);
                f[j] = add(f[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// FIPS 203 Algorithm 10.
fn ntt_inverse(f: &mut Poly) {
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = add(t, f[j + len]);
                f[j + len] = mul(zeta, sub(f[j + len], t));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = mul(*c, N_INV);
    }
}

/// FIPS 203 Algorithms 11 and 12: product of two polynomials in the NTT domain.
fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = [0u16; N];
    for i in 0..128 {
        let (a0, a1, b0, b1) = (f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]);
        h[2 * i] = add(mul(a0, b0), mul(mul(a1, b1), GAMMAS[i]));
        h[2 * i + 1] = add(mul(a0, b1), mul(a1, b0));
    }
    h
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    core::array::from_fn(|i| add(a[i], b[i]))
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    core::array::from_fn(|i| sub(a[i], b[i]))
}

/// `sum_j a[j] ∘ b[j]` in the NTT domain.
fn dot_ntt(a: &[Poly], b: &[Poly]) -> Poly {
    let mut acc = [0u16; N];
    for (x, y) in a.iter().zip(b) {
        acc = poly_add(&acc, &multiply_ntts(x, y));
    }
    acc
}

// ---------------------------------------------------------------------------------------------
// Compression and byte encoding (FIPS 203 §4.2.1, Algorithms 5 and 6)
// ---------------------------------------------------------------------------------------------

/// `Compress_d(x) = round(2^d · x / q) mod 2^d`, by multiply-shift (no division).
#[inline]
const fn compress(x: u16, d: u32) -> u16 {
    // ceil(2^32 / q) = 1_290_168: exact for every x < q and d <= 11 (checked exhaustively).
    let num = ((x as u64) << d) + (Q as u64 / 2);
    (((num * 1_290_168) >> 32) as u32 & ((1u32 << d) - 1)) as u16
}

/// `Decompress_d(y) = round(q · y / 2^d)`.
#[inline]
const fn decompress(y: u16, d: u32) -> u16 {
    ((y as u32 * Q + (1 << (d - 1))) >> d) as u16
}

/// FIPS 203 Algorithm 5 for `d <= 12`.
fn byte_encode(f: &Poly, d: u32, out: &mut Vec<u8>) {
    let mut acc = 0u64;
    let mut bits = 0u32;
    for &c in f {
        acc |= (c as u64) << bits;
        bits += d;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
}

/// FIPS 203 Algorithm 6. For `d = 12` values are reduced mod q.
fn byte_decode(bytes: &[u8], d: u32) -> Poly {
    let mut f = [0u16; N];
    let mask = (1u64 << d) - 1;
    let mut acc = 0u64;
    let mut bits = 0u32;
    let mut idx = 0;
    for &b in bytes {
        acc |= (b as u64) << bits;
        bits += 8;
        while bits >= d && idx < N {
            let v = (acc & mask) as u32;
            f[idx] = if d == 12 { reduce(v) } else { v as u16 };
            idx += 1;
            acc >>= d;
            bits -= d;
        }
    }
    f
}

// ---------------------------------------------------------------------------------------------
// Sampling (FIPS 203 Algorithms 7 and 8) and hash functions (§4.1)
// ---------------------------------------------------------------------------------------------

/// Algorithm 7: rejection-samples an NTT-domain polynomial from `SHAKE128(rho ‖ j ‖ i)`.
/// Operates on public data only.
fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.update(rho).update(&[j, i]);
    let mut reader = xof.finalize_xof();
    let mut a = [0u16; N];
    let mut filled = 0;
    let mut buf = [0u8; 168];
    while filled < N {
        reader.squeeze(&mut buf);
        for c in buf.as_chunks::<3>().0 {
            let d1 = c[0] as u16 | ((c[1] as u16 & 0x0f) << 8);
            let d2 = (c[1] as u16 >> 4) | ((c[2] as u16) << 4);
            if (d1 as u32) < Q && filled < N {
                a[filled] = d1;
                filled += 1;
            }
            if (d2 as u32) < Q && filled < N {
                a[filled] = d2;
                filled += 1;
            }
        }
    }
    a
}

/// Algorithm 8: centered binomial sample `CBD_eta` from `PRF_eta(s, n) = SHAKE256(s ‖ n)`.
fn sample_cbd(seed: &[u8; 32], nonce: u8, eta: usize) -> Poly {
    let mut prf = [0u8; 64 * 3];
    let prf = &mut prf[..64 * eta];
    let mut x = Shake256::new();
    x.update(seed).update(&[nonce]);
    x.finalize_xof().squeeze(prf);
    let mut f = [0u16; N];
    for (i, c) in f.iter_mut().enumerate() {
        let mut a = 0u32;
        let mut b = 0u32;
        for j in 0..eta {
            let bit = |k: usize| ((prf[k / 8] >> (k % 8)) & 1) as u32;
            a += bit(2 * i * eta + j);
            b += bit(2 * i * eta + eta + j);
        }
        *c = sub(a as u16, b as u16);
    }
    prf.fill(0);
    core::hint::black_box(&prf);
    f
}

fn g(parts: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
    let mut h = Sha3_512::new();
    for p in parts {
        h.update(p);
    }
    let out = h.finalize();
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&out[..32]);
    b.copy_from_slice(&out[32..]);
    (a, b)
}

fn h(data: &[u8]) -> [u8; 32] {
    let mut x = Sha3_256::new();
    x.update(data);
    x.finalize()
}

fn j(z: &[u8], c: &[u8]) -> [u8; 32] {
    let mut x = Shake256::new();
    x.update(z).update(c);
    let mut out = [0u8; 32];
    x.finalize_xof().squeeze(&mut out);
    out
}

// ---------------------------------------------------------------------------------------------
// K-PKE (FIPS 203 Algorithms 13-15) and ML-KEM (Algorithms 16-21)
// ---------------------------------------------------------------------------------------------

impl MlKemParams {
    fn matrix(&self, rho: &[u8; 32]) -> Vec<Vec<Poly>> {
        (0..self.k)
            .map(|i| {
                (0..self.k)
                    .map(|jj| sample_ntt(rho, jj as u8, i as u8))
                    .collect()
            })
            .collect()
    }

    /// Algorithm 13.
    fn pke_keygen(&self, d: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let (rho, mut sigma) = g(&[d, &[self.k as u8]]);
        let a_hat = self.matrix(&rho);
        let mut nonce = 0u8;
        let mut s_hat = SecretPolys(Vec::with_capacity(self.k));
        for _ in 0..self.k {
            let mut s = sample_cbd(&sigma, nonce, self.eta1);
            nonce += 1;
            ntt(&mut s);
            s_hat.0.push(s);
        }
        let mut e_hat = SecretPolys(Vec::with_capacity(self.k));
        for _ in 0..self.k {
            let mut e = sample_cbd(&sigma, nonce, self.eta1);
            nonce += 1;
            ntt(&mut e);
            e_hat.0.push(e);
        }
        sigma.fill(0);
        core::hint::black_box(&sigma);

        let mut ek = Vec::with_capacity(self.encapsulation_key_bytes);
        for i in 0..self.k {
            let t_hat = poly_add(&dot_ntt(&a_hat[i], &s_hat.0), &e_hat.0[i]);
            byte_encode(&t_hat, 12, &mut ek);
        }
        ek.extend_from_slice(&rho);
        let mut dk = Vec::with_capacity(384 * self.k);
        for s in &s_hat.0 {
            byte_encode(s, 12, &mut dk);
        }
        (ek, dk)
    }

    /// Algorithm 14.
    fn pke_encrypt(&self, ek: &[u8], m: &[u8; 32], r: &[u8; 32]) -> Vec<u8> {
        let t_hat: Vec<Poly> = ek[..384 * self.k]
            .as_chunks::<384>()
            .0
            .iter()
            .map(|c| byte_decode(c, 12))
            .collect();
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&ek[384 * self.k..]);
        let a_hat = self.matrix(&rho);

        let mut nonce = 0u8;
        let mut y_hat = SecretPolys(Vec::with_capacity(self.k));
        for _ in 0..self.k {
            let mut y = sample_cbd(r, nonce, self.eta1);
            nonce += 1;
            ntt(&mut y);
            y_hat.0.push(y);
        }
        let mut e1 = SecretPolys(Vec::with_capacity(self.k));
        for _ in 0..self.k {
            e1.0.push(sample_cbd(r, nonce, self.eta2));
            nonce += 1;
        }
        let e2 = SecretPolys(vec![sample_cbd(r, nonce, self.eta2)]);

        let mut c = Vec::with_capacity(self.ciphertext_bytes);
        for i in 0..self.k {
            // u[i] = NTT^-1( sum_j A_hat[j][i] ∘ y_hat[j] ) + e1[i]
            let column: Vec<Poly> = (0..self.k).map(|jj| a_hat[jj][i]).collect();
            let mut u = dot_ntt(&column, &y_hat.0);
            ntt_inverse(&mut u);
            let u = poly_add(&u, &e1.0[i]);
            let compressed: Poly = core::array::from_fn(|n| compress(u[n], self.du));
            byte_encode(&compressed, self.du, &mut c);
        }
        let mu_bits = byte_decode(m, 1);
        let mu: Poly = core::array::from_fn(|n| decompress(mu_bits[n], 1));
        let mut v = dot_ntt(&t_hat, &y_hat.0);
        ntt_inverse(&mut v);
        let v = poly_add(&poly_add(&v, &e2.0[0]), &mu);
        let compressed: Poly = core::array::from_fn(|n| compress(v[n], self.dv));
        byte_encode(&compressed, self.dv, &mut c);
        c
    }

    /// Algorithm 15.
    fn pke_decrypt(&self, dk_pke: &[u8], c: &[u8]) -> [u8; 32] {
        let u_len = 32 * self.du as usize;
        let mut u_hat = SecretPolys(Vec::with_capacity(self.k));
        for chunk in c[..u_len * self.k].chunks_exact(u_len) {
            let raw = byte_decode(chunk, self.du);
            let mut u: Poly = core::array::from_fn(|n| decompress(raw[n], self.du));
            ntt(&mut u);
            u_hat.0.push(u);
        }
        let raw_v = byte_decode(&c[u_len * self.k..], self.dv);
        let v: Poly = core::array::from_fn(|n| decompress(raw_v[n], self.dv));
        let s_hat = SecretPolys(
            dk_pke
                .as_chunks::<384>()
                .0
                .iter()
                .map(|ch| byte_decode(ch, 12))
                .collect(),
        );
        let mut su = dot_ntt(&s_hat.0, &u_hat.0);
        ntt_inverse(&mut su);
        let w = SecretPolys(vec![poly_sub(&v, &su)]);
        su.fill(0);
        let bits: Poly = core::array::from_fn(|n| compress(w.0[0][n], 1));
        let mut m = Vec::with_capacity(32);
        byte_encode(&bits, 1, &mut m);
        let mut out = [0u8; 32];
        out.copy_from_slice(&m);
        m.fill(0);
        out
    }

    /// `ML-KEM.KeyGen_internal(d, z)` (Algorithm 16): `(encapsulation key, decapsulation key)`.
    pub fn keygen_internal(&self, d: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, MlKemDecapsulationKey) {
        let (ek, mut dk_pke) = self.pke_keygen(d);
        let mut dk = Vec::with_capacity(self.decapsulation_key_bytes);
        dk.extend_from_slice(&dk_pke);
        dk.extend_from_slice(&ek);
        dk.extend_from_slice(&h(&ek));
        dk.extend_from_slice(z);
        dk_pke.fill(0);
        (ek, MlKemDecapsulationKey(dk))
    }

    /// `ML-KEM.KeyGen` (Algorithm 19) with fresh operating-system randomness.
    pub fn keygen(&self) -> (Vec<u8>, MlKemDecapsulationKey) {
        let mut d = os_random_32();
        let mut z = os_random_32();
        let out = self.keygen_internal(&d, &z);
        d.fill(0);
        z.fill(0);
        out
    }

    /// FIPS 203 §7.2 input check: right length, and every coefficient already reduced mod q.
    pub fn check_encapsulation_key(&self, ek: &[u8]) -> bool {
        if ek.len() != self.encapsulation_key_bytes {
            return false;
        }
        let mut re = Vec::with_capacity(384 * self.k);
        for chunk in ek[..384 * self.k].as_chunks::<384>().0.iter() {
            byte_encode(&byte_decode(chunk, 12), 12, &mut re);
        }
        re == ek[..384 * self.k]
    }

    /// FIPS 203 §7.3 input check: right length and the embedded `H(ek)` matches.
    pub fn check_decapsulation_key(&self, dk: &[u8]) -> bool {
        if dk.len() != self.decapsulation_key_bytes {
            return false;
        }
        let ek = &dk[384 * self.k..768 * self.k + 32];
        ct_eq_slice(&h(ek), &dk[768 * self.k + 32..768 * self.k + 64])
    }

    /// Validates and pre-expands `dk` into a [`PreparedMlKemDecapsKey`] so repeated
    /// [`Self::decapsulate_prepared`] calls skip `H(ek)`, `byte_decode`, and `Shake128` `Â` sampling.
    pub fn prepare_decapsulation_key(
        &self,
        dk: &MlKemDecapsulationKey,
    ) -> Result<PreparedMlKemDecapsKey, MlKemError> {
        let dk = dk.as_bytes();
        if dk.len() != self.decapsulation_key_bytes {
            return Err(MlKemError::InvalidLength);
        }
        if !self.check_decapsulation_key(dk) {
            return Err(MlKemError::InvalidDecapsulationKey);
        }
        let k = self.k;
        let dk_pke = &dk[..384 * k];
        let ek = &dk[384 * k..768 * k + 32];
        if !self.check_encapsulation_key(ek) {
            return Err(MlKemError::InvalidEncapsulationKey);
        }
        let mut h_ek = [0u8; 32];
        h_ek.copy_from_slice(&dk[768 * k + 32..768 * k + 64]);
        let mut z = [0u8; 32];
        z.copy_from_slice(&dk[768 * k + 64..]);

        let s_hat = SecretPolys(
            dk_pke
                .as_chunks::<384>()
                .0
                .iter()
                .map(|ch| byte_decode(ch, 12))
                .collect(),
        );
        let t_hat: Vec<Poly> = ek[..384 * k]
            .as_chunks::<384>()
            .0
            .iter()
            .map(|ch| byte_decode(ch, 12))
            .collect();
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&ek[384 * k..]);
        let a_hat = self.matrix(&rho);
        let mut a_hat_t = Vec::with_capacity(k * k);
        for i in 0..k {
            for row in &a_hat {
                a_hat_t.push(row[i]);
            }
        }

        Ok(PreparedMlKemDecapsKey {
            params: *self,
            s_hat,
            t_hat: t_hat.into_boxed_slice(),
            a_hat_t: a_hat_t.into_boxed_slice(),
            h_ek,
            z: SecretSeed32(z),
        })
    }

    fn pke_decrypt_prepared(&self, s_hat: &[Poly], c: &[u8]) -> [u8; 32] {
        let u_len = 32 * self.du as usize;
        let mut u_hat = SecretPolys(Vec::with_capacity(self.k));
        for chunk in c[..u_len * self.k].chunks_exact(u_len) {
            let raw = byte_decode(chunk, self.du);
            let mut u: Poly = core::array::from_fn(|n| decompress(raw[n], self.du));
            ntt(&mut u);
            u_hat.0.push(u);
        }
        let raw_v = byte_decode(&c[u_len * self.k..], self.dv);
        let v: Poly = core::array::from_fn(|n| decompress(raw_v[n], self.dv));
        let mut su = dot_ntt(s_hat, &u_hat.0);
        ntt_inverse(&mut su);
        let w = SecretPolys(vec![poly_sub(&v, &su)]);
        su.fill(0);
        let bits: Poly = core::array::from_fn(|n| compress(w.0[0][n], 1));
        let mut m = Vec::with_capacity(32);
        byte_encode(&bits, 1, &mut m);
        let mut out = [0u8; 32];
        out.copy_from_slice(&m);
        crate::zeroize_bytes(&mut m);
        out
    }

    fn pke_encrypt_prepared(
        &self,
        t_hat: &[Poly],
        a_hat_t: &[Poly],
        m: &[u8; 32],
        r: &[u8; 32],
    ) -> Vec<u8> {
        let k = self.k;
        let mut nonce = 0u8;
        let mut y_hat = SecretPolys(Vec::with_capacity(k));
        for _ in 0..k {
            let mut y = sample_cbd(r, nonce, self.eta1);
            nonce += 1;
            ntt(&mut y);
            y_hat.0.push(y);
        }
        let mut e1 = SecretPolys(Vec::with_capacity(k));
        for _ in 0..k {
            e1.0.push(sample_cbd(r, nonce, self.eta2));
            nonce += 1;
        }
        let e2 = SecretPolys(vec![sample_cbd(r, nonce, self.eta2)]);

        let mut c = Vec::with_capacity(self.ciphertext_bytes);
        for i in 0..k {
            let mut u = dot_ntt(&a_hat_t[i * k..(i + 1) * k], &y_hat.0);
            ntt_inverse(&mut u);
            let u = poly_add(&u, &e1.0[i]);
            let compressed: Poly = core::array::from_fn(|n| compress(u[n], self.du));
            byte_encode(&compressed, self.du, &mut c);
        }
        let mu_bits = byte_decode(m, 1);
        let mu: Poly = core::array::from_fn(|n| decompress(mu_bits[n], 1));
        let mut v = dot_ntt(t_hat, &y_hat.0);
        ntt_inverse(&mut v);
        let v = poly_add(&poly_add(&v, &e2.0[0]), &mu);
        let compressed: Poly = core::array::from_fn(|n| compress(v[n], self.dv));
        byte_encode(&compressed, self.dv, &mut c);
        c
    }

    /// `ML-KEM.Decaps_internal` (Algorithm 18) using a [`PreparedMlKemDecapsKey`].
    pub fn decapsulate_prepared(
        &self,
        prepared: &PreparedMlKemDecapsKey,
        c: &[u8],
    ) -> Result<[u8; 32], MlKemError> {
        if &prepared.params != self || c.len() != self.ciphertext_bytes {
            return Err(MlKemError::InvalidLength);
        }
        let mut m_prime = self.pke_decrypt_prepared(&prepared.s_hat.0, c);
        let (mut k_prime, mut r_prime) = g(&[&m_prime, &prepared.h_ek]);
        let k_bar = j(&prepared.z.0, c);
        let c_prime =
            self.pke_encrypt_prepared(&prepared.t_hat, &prepared.a_hat_t, &m_prime, &r_prime);
        let equal = 0u8.wrapping_sub(ct_eq_slice(c, &c_prime) as u8);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = (k_prime[i] & equal) | (k_bar[i] & !equal);
        }
        crate::zeroize_bytes(&mut m_prime);
        crate::zeroize_bytes(&mut k_prime);
        crate::zeroize_bytes(&mut r_prime);
        Ok(out)
    }

    /// `ML-KEM.Encaps_internal(ek, m)` (Algorithm 17): `(shared secret, ciphertext)`.
    pub fn encapsulate_internal(
        &self,
        ek: &[u8],
        m: &[u8; 32],
    ) -> Result<([u8; 32], Vec<u8>), MlKemError> {
        if ek.len() != self.encapsulation_key_bytes {
            return Err(MlKemError::InvalidLength);
        }
        if !self.check_encapsulation_key(ek) {
            return Err(MlKemError::InvalidEncapsulationKey);
        }
        let (key, mut r) = g(&[m, &h(ek)]);
        let c = self.pke_encrypt(ek, m, &r);
        r.fill(0);
        Ok((key, c))
    }

    /// `ML-KEM.Encaps` (Algorithm 20) with fresh operating-system randomness.
    pub fn encapsulate(&self, ek: &[u8]) -> Result<([u8; 32], Vec<u8>), MlKemError> {
        let mut m = os_random_32();
        let out = self.encapsulate_internal(ek, &m);
        m.fill(0);
        out
    }

    /// `ML-KEM.Decaps_internal(dk, c)` (Algorithm 18) with implicit rejection: a tampered
    /// ciphertext yields a pseudorandom key (`J(z ‖ c)`) instead of an error, chosen in
    /// constant time.
    pub fn decapsulate(
        &self,
        dk: &MlKemDecapsulationKey,
        c: &[u8],
    ) -> Result<[u8; 32], MlKemError> {
        let dk = dk.as_bytes();
        if c.len() != self.ciphertext_bytes || dk.len() != self.decapsulation_key_bytes {
            return Err(MlKemError::InvalidLength);
        }
        if !self.check_decapsulation_key(dk) {
            return Err(MlKemError::InvalidDecapsulationKey);
        }
        let k = self.k;
        let dk_pke = &dk[..384 * k];
        let ek = &dk[384 * k..768 * k + 32];
        let h_ek = &dk[768 * k + 32..768 * k + 64];
        let z = &dk[768 * k + 64..];

        let mut m_prime = self.pke_decrypt(dk_pke, c);
        let (mut k_prime, mut r_prime) = g(&[&m_prime, h_ek]);
        let k_bar = j(z, c);
        let c_prime = self.pke_encrypt(ek, &m_prime, &r_prime);
        let equal = 0u8.wrapping_sub(ct_eq_slice(c, &c_prime) as u8); // 0xff if equal
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = (k_prime[i] & equal) | (k_bar[i] & !equal);
        }
        m_prime.fill(0);
        k_prime.fill(0);
        r_prime.fill(0);
        core::hint::black_box((&m_prime, &k_prime, &r_prime));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_fips_203_table_3() {
        assert_eq!(
            (
                ML_KEM_512.encapsulation_key_bytes,
                ML_KEM_512.decapsulation_key_bytes,
                ML_KEM_512.ciphertext_bytes
            ),
            (800, 1_632, 768)
        );
        assert_eq!(
            (
                ML_KEM_768.encapsulation_key_bytes,
                ML_KEM_768.decapsulation_key_bytes,
                ML_KEM_768.ciphertext_bytes
            ),
            (1_184, 2_400, 1_088)
        );
        assert_eq!(
            (
                ML_KEM_1024.encapsulation_key_bytes,
                ML_KEM_1024.decapsulation_key_bytes,
                ML_KEM_1024.ciphertext_bytes
            ),
            (1_568, 3_168, 1_568)
        );
    }

    #[test]
    fn branch_free_arithmetic_matches_the_definitions_for_every_input() {
        for x in 0..(1u32 << 24) {
            assert_eq!(reduce(x) as u32, x % Q, "reduce({x})");
        }
        for a in 0..Q {
            for d in 1..=11u32 {
                // Compress_d(x) = round(2^d x / q) mod 2^d, round half up.
                let want = (((a as u64) << d) * 2 + Q as u64) / (2 * Q as u64) % (1 << d);
                assert_eq!(compress(a as u16, d) as u64, want, "compress({a}, {d})");
            }
        }
        for d in 1..=11u32 {
            for y in 0..(1u32 << d) {
                let want = ((y as u64 * Q as u64) * 2 + (1 << d)) / (2 << d);
                assert_eq!(decompress(y as u16, d) as u64, want, "decompress({y}, {d})");
            }
        }
    }

    #[test]
    fn ntt_tables_and_round_trip() {
        assert_eq!(ZETAS[1], 1_729);
        assert_eq!(GAMMAS[0], 17);
        assert_eq!(mul(N_INV, 128), 1);
        let mut f: Poly = core::array::from_fn(|i| (i as u32 * 37 % Q) as u16);
        let orig = f;
        ntt(&mut f);
        ntt_inverse(&mut f);
        assert_eq!(f, orig);
    }

    #[test]
    fn encapsulate_and_decapsulate_agree_and_reject_tampering() {
        for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
            let (ek, dk) = p.keygen();
            assert_eq!(ek.len(), p.encapsulation_key_bytes);
            assert!(p.check_encapsulation_key(&ek));
            assert!(p.check_decapsulation_key(dk.as_bytes()));
            let (k1, c) = p.encapsulate(&ek).unwrap();
            assert_eq!(c.len(), p.ciphertext_bytes);
            assert_eq!(p.decapsulate(&dk, &c).unwrap(), k1, "{}", p.name);
            // Tampered ciphertext: implicit rejection gives a different, deterministic key.
            let mut bad = c.clone();
            bad[5] ^= 1;
            let k_bad = p.decapsulate(&dk, &bad).unwrap();
            assert_ne!(k_bad, k1);
            assert_eq!(p.decapsulate(&dk, &bad).unwrap(), k_bad);
            // Wrong lengths are errors, not keys.
            assert_eq!(p.decapsulate(&dk, &c[1..]), Err(MlKemError::InvalidLength));
            assert_eq!(p.encapsulate(&ek[1..]), Err(MlKemError::InvalidLength));

            // PreparedMlKemDecapsKey agrees bit-for-bit on valid and tampered ciphertexts:
            let prepared = p.prepare_decapsulation_key(&dk).unwrap();
            assert_eq!(prepared.params(), p);
            assert_eq!(prepared.decapsulate(&c).unwrap(), k1);
            assert_eq!(prepared.decapsulate(&bad).unwrap(), k_bad);
            assert_eq!(
                prepared.decapsulate(&c[1..]),
                Err(MlKemError::InvalidLength)
            );
        }
    }
}
