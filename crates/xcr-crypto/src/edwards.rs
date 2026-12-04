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

//! Twisted Edwards Curve25519 (`-x^2 + y^2 = 1 + d*x^2*y^2 mod 2^255-19`) group operations
//! and prime-order `Scalar` arithmetic modulo `l = 2^252 + 27742317777372353535851937790883648493`.
//!
//! Powers homomorphic Pedersen commitments `C = v*B + r*H`, AOS Borromean 64-bit range proofs,
//! and Confidential Transaction excess balance signatures in pure safe `#![forbid(unsafe_code)]` Rust.

use core::ops::{Add, Mul, Neg, Sub};
use std::sync::OnceLock;

use crate::x25519::{
    EIGHT_P, Fe25519, carry25519, fe_add_lazy, fe_batch_inv, fe_inv, fe_mul, fe_pow_2_250_minus_1,
    fe_sq, fe_sq_n, fe_sub_lazy, fe_sub_lazy4, pack25519, sel25519, unpack25519,
};
use crate::{Sha256, ct_eq_slice, domain_hash};

struct CachedCurveConsts {
    d: Fe25519,
    d2: Fe25519,
    sqrt_m1: Fe25519,
}

#[derive(Clone, Copy)]
pub(crate) struct AffineNielsPoint {
    pub(crate) y_plus_x: Fe25519,
    pub(crate) y_minus_x: Fe25519,
    pub(crate) xy2d: Fe25519,
}

impl AffineNielsPoint {
    #[inline]
    pub(crate) const fn identity() -> Self {
        Self {
            y_plus_x: [1, 0, 0, 0, 0],
            y_minus_x: [1, 0, 0, 0, 0],
            xy2d: [0; 5],
        }
    }
}

struct PositionalNielsTable {
    windows: [[AffineNielsPoint; 8]; 64],
    carry_256: AffineNielsPoint,
}

struct CachedGenerators {
    b: EdwardsPoint,
    h: EdwardsPoint,
    b_table: PrecomputedPointTable,
    h_table: PrecomputedPointTable,
    b_pos: Box<PositionalNielsTable>,
    h_pos: Box<PositionalNielsTable>,
}

static CURVE_CONSTS: OnceLock<CachedCurveConsts> = OnceLock::new();
static GENERATORS: OnceLock<CachedGenerators> = OnceLock::new();

#[inline]
fn curve_consts() -> &'static CachedCurveConsts {
    CURVE_CONSTS.get_or_init(|| {
        let (d, d2) = compute_edwards_d_and_2d();
        let sqrt_m1 = compute_sqrt_m1();
        CachedCurveConsts { d, d2, sqrt_m1 }
    })
}

#[inline]
fn generators() -> &'static CachedGenerators {
    GENERATORS.get_or_init(|| {
        let b = EdwardsPoint::compute_basepoint_b();
        let h = EdwardsPoint::compute_generator_h();
        let b_table = PrecomputedPointTable::new(&b);
        let h_table = PrecomputedPointTable::new(&h);
        let b_pos = PositionalNielsTable::new(&b);
        let h_pos = PositionalNielsTable::new(&h);
        CachedGenerators {
            b,
            h,
            b_table,
            h_table,
            b_pos,
            h_pos,
        }
    })
}

/// Low 128 bits of the RFC 8032 Curve25519 prime subgroup order
/// `l = 2^252 + 27742317777372353535851937790883648493`.
const L_LO: u128 = 27_742_317_777_372_353_535_851_937_790_883_648_493_u128;
const L_HI: u128 = 1_u128 << 124;

#[inline]
const fn fe_zero() -> Fe25519 {
    [0u64; 5]
}

#[inline]
const fn fe_one() -> Fe25519 {
    [1, 0, 0, 0, 0]
}

#[inline]
fn fe_add_reduced(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let mut o = [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ];
    carry25519(&mut o);
    o
}

#[inline]
fn fe_sub_reduced(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let mut o = [
        (a[0] + EIGHT_P[0]) - b[0],
        (a[1] + EIGHT_P[1]) - b[1],
        (a[2] + EIGHT_P[2]) - b[2],
        (a[3] + EIGHT_P[3]) - b[3],
        (a[4] + EIGHT_P[4]) - b[4],
    ];
    carry25519(&mut o);
    o
}

#[inline]
fn fe_neg(a: &Fe25519) -> Fe25519 {
    fe_sub_reduced(&fe_zero(), a)
}

/// Computes `d = -121665 / 121666 mod p` and `2*d mod p`.
fn compute_edwards_d_and_2d() -> (Fe25519, Fe25519) {
    let n121665: Fe25519 = [121_665, 0, 0, 0, 0];
    let n121666: Fe25519 = [121_666, 0, 0, 0, 0];
    let d = fe_neg(&fe_mul(&n121665, &fe_inv(&n121666)));
    let d2 = fe_add_reduced(&d, &d);
    (d, d2)
}

/// Computes `sqrt(-1) = 2^((p - 1) / 4) = 2^(2^253 - 5) mod p`.
fn compute_sqrt_m1() -> Fe25519 {
    let two: Fe25519 = [2, 0, 0, 0, 0];
    let mut acc = fe_one();
    let mut cur = two;
    for bit in 0..=252 {
        if bit != 2 {
            acc = fe_mul(&acc, &cur);
        }
        cur = fe_sq(&cur);
    }
    acc
}

/// Computes `z^((p - 5) / 8) = z^(2^252 - 3) mod p` via DJB addition chain (`251S + 11M`).
#[inline]
fn pow_2_252_minus_3(z: &Fe25519) -> Fe25519 {
    let (z_250_0, _) = fe_pow_2_250_minus_1(z);
    fe_mul(&fe_sq_n(&z_250_0, 2), z)
}

/// Element of the scalar field `Z_l` (`l = 2^252 + 27742317777372353535851937790883648493`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Scalar(pub [u8; 32]);

impl PartialEq for Scalar {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(&self.0, &other.0)
    }
}

impl Eq for Scalar {}

impl Scalar {
    pub const ZERO: Self = Self([0u8; 32]);

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        let mut out = [0u8; 32];
        let b = v.to_le_bytes();
        out[0] = b[0];
        out[1] = b[1];
        out[2] = b[2];
        out[3] = b[3];
        out[4] = b[4];
        out[5] = b[5];
        out[6] = b[6];
        out[7] = b[7];
        Self(out)
    }

    /// Deterministically hashes domain-separated inputs to a uniform `Scalar` mod `l` (512-bit wide reduction)
    /// without allocating intermediate `Vec<u8>` buffers.
    pub fn hash_from_parts(domain: &str, parts: &[&[u8]]) -> Self {
        let mut base = Sha256::new();
        base.update(&(domain.len() as u32).to_le_bytes());
        base.update(domain.as_bytes());
        base.update(&2u32.to_le_bytes());
        base.update(&1u64.to_le_bytes());

        let mut h_lo = base.clone();
        h_lo.update(&[0u8]);
        let mut h_hi = base;
        h_hi.update(&[1u8]);

        let concat_len: u64 = parts.iter().map(|p| (p.len() as u64) + 8).sum();
        let concat_len_bytes = concat_len.to_le_bytes();
        h_lo.update(&concat_len_bytes);
        h_hi.update(&concat_len_bytes);

        for p in parts {
            let len_bytes = (p.len() as u64).to_le_bytes();
            h_lo.update(&len_bytes);
            h_lo.update(p);
            h_hi.update(&len_bytes);
            h_hi.update(p);
        }

        let mut wide = [0u8; 64];
        wide[..32].copy_from_slice(&h_lo.finalize());
        wide[32..].copy_from_slice(&h_hi.finalize());
        Self::from_bytes_mod_order_wide(&wide)
    }

    /// Reduces a canonical 32-byte encoding modulo `l`, returning `None` if `bytes >= l`.
    #[inline]
    pub fn from_canonical_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let (lo, hi) = bytes32_to_u128_pair(bytes);
        if (hi, lo) >= (L_HI, L_LO) {
            return None;
        }
        Some(Self(*bytes))
    }

    /// Reduces an arbitrary 512-bit little-endian integer modulo `l`.
    #[inline]
    pub fn from_bytes_mod_order_wide(wide: &[u8; 64]) -> Self {
        let mut limbs = [0u128; 8];
        for i in 0..8 {
            limbs[i] = u64::from_le_bytes(wide[i * 8..(i + 1) * 8].try_into().unwrap()) as u128;
        }
        Self(reduce_512_limbs_mod_l(limbs))
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Dedicated symmetric squaring (`10` `u128` multiplications vs `16` in `Mul`).
    #[inline]
    pub fn square(&self) -> Self {
        const M64: u128 = 0xffff_ffff_ffff_ffff;
        let a0 = u64::from_le_bytes(self.0[0..8].try_into().unwrap()) as u128;
        let a1 = u64::from_le_bytes(self.0[8..16].try_into().unwrap()) as u128;
        let a2 = u64::from_le_bytes(self.0[16..24].try_into().unwrap()) as u128;
        let a3 = u64::from_le_bytes(self.0[24..32].try_into().unwrap()) as u128;

        let m01 = a0 * a1;
        let m02 = a0 * a2;
        let m03 = a0 * a3;
        let m12 = a1 * a2;
        let m13 = a1 * a3;
        let m23 = a2 * a3;

        let mut p = [0u128; 8];
        p[1] = m01 & M64;
        p[2] = (m01 >> 64) + (m02 & M64);
        p[3] = (m02 >> 64) + (m03 & M64) + (m12 & M64);
        p[4] = (m03 >> 64) + (m12 >> 64) + (m13 & M64);
        p[5] = (m13 >> 64) + (m23 & M64);
        p[6] = m23 >> 64;

        for slot in &mut p[1..=6] {
            *slot <<= 1;
        }

        let s0 = a0 * a0;
        let s1 = a1 * a1;
        let s2 = a2 * a2;
        let s3 = a3 * a3;

        p[0] += s0 & M64;
        p[1] += s0 >> 64;
        p[2] += s1 & M64;
        p[3] += s1 >> 64;
        p[4] += s2 & M64;
        p[5] += s2 >> 64;
        p[6] += s3 & M64;
        p[7] += s3 >> 64;

        for i in 0..7 {
            let c = p[i] >> 64;
            p[i] &= M64;
            p[i + 1] += c;
        }
        Self(reduce_512_limbs_mod_l(p))
    }

    /// Multiplicative inverse modulo prime `l` via 4-bit windowed Fermat exponentiation (`self^(l - 2) mod l`).
    /// Exploits the 124 consecutive zero bits `[128..=251]` of `l - 2 = 2^252 + L_LO - 2`.
    pub fn invert(&self) -> Option<Self> {
        if *self == Self::ZERO {
            return None;
        }
        const EXP_LO: u128 = L_LO - 2;
        let mut tbl = [Self::ZERO; 16];
        tbl[0] = Self::from_u64(1);
        tbl[1] = *self;
        tbl[2] = self.square();
        for i in 3..16 {
            tbl[i] = if (i & 1) == 0 {
                tbl[i / 2].square()
            } else {
                tbl[i - 1] * *self
            };
        }

        // Start from bit 252 (`acc = self^1`), then square 124 times across zero bits 251..=128:
        let mut acc = *self;
        for _ in 0..124 {
            acc = acc.square();
        }
        // Process bottom 128 bits (`EXP_LO`) in 32 4-bit windows (public constant exponent):
        for nib_idx in (0..32).rev() {
            acc = acc.square().square().square().square();
            let nib = ((EXP_LO >> (nib_idx * 4)) & 0x0f) as usize;
            if nib != 0 {
                acc = acc * tbl[nib];
            }
        }
        Some(acc)
    }

    /// Montgomery batch inversion over `Z_l` (`1` inversion + `3*(n-1)` multiplications).
    /// Returns `None` if any element in `scalars` is `Scalar::ZERO`.
    pub fn batch_invert(scalars: &mut [Scalar]) -> Option<()> {
        let n = scalars.len();
        if n == 0 {
            return Some(());
        }
        if scalars.contains(&Self::ZERO) {
            return None;
        }
        if n == 1 {
            scalars[0] = scalars[0].invert()?;
            return Some(());
        }
        if n <= 64 {
            let mut prefix = [Self::ZERO; 64];
            prefix[0] = scalars[0];
            for i in 1..n {
                prefix[i] = prefix[i - 1] * scalars[i];
            }
            let mut inv_acc = prefix[n - 1].invert()?;
            for i in (1..n).rev() {
                let orig = scalars[i];
                scalars[i] = inv_acc * prefix[i - 1];
                inv_acc = inv_acc * orig;
            }
            scalars[0] = inv_acc;
            return Some(());
        }

        let mut prefix = vec![Self::ZERO; n];
        prefix[0] = scalars[0];
        for i in 1..n {
            prefix[i] = prefix[i - 1] * scalars[i];
        }
        let mut inv_acc = prefix[n - 1].invert()?;
        for i in (1..n).rev() {
            let orig = scalars[i];
            scalars[i] = inv_acc * prefix[i - 1];
            inv_acc = inv_acc * orig;
        }
        scalars[0] = inv_acc;
        Some(())
    }
}

impl Add for Scalar {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self::Output {
        let (a_lo, a_hi) = bytes32_to_u128_pair(&self.0);
        let (b_lo, b_hi) = bytes32_to_u128_pair(&rhs.0);
        let (sum_lo, carry) = a_lo.overflowing_add(b_lo);
        let sum_hi = a_hi.wrapping_add(b_hi).wrapping_add(carry as u128);

        let (sub_lo, b1) = sum_lo.overflowing_sub(L_LO);
        let (sub_hi, b2) = sum_hi.overflowing_sub(L_HI.wrapping_add(b1 as u128));
        let keep_mask = (b2 as u128).wrapping_neg();
        let final_lo = (sub_lo & !keep_mask) | (sum_lo & keep_mask);
        let final_hi = (sub_hi & !keep_mask) | (sum_hi & keep_mask);
        Self(u128_pair_to_bytes32(final_lo, final_hi))
    }
}

impl Sub for Scalar {
    type Output = Self;

    #[inline]
    fn sub(self, rhs: Self) -> Self::Output {
        self + (-rhs)
    }
}

impl Neg for Scalar {
    type Output = Self;

    #[inline]
    fn neg(self) -> Self::Output {
        let (lo, hi) = bytes32_to_u128_pair(&self.0);
        let (sub_lo, borrow) = L_LO.overflowing_sub(lo);
        let sub_hi = L_HI.wrapping_sub(hi).wrapping_sub(borrow as u128);
        let nz = (lo as u64) | ((lo >> 64) as u64) | (hi as u64) | ((hi >> 64) as u64);
        let is_nz = ((nz | nz.wrapping_neg()) >> 63) as u128;
        let mask = is_nz.wrapping_neg();
        Self(u128_pair_to_bytes32(sub_lo & mask, sub_hi & mask))
    }
}

impl Mul for Scalar {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: Self) -> Self::Output {
        let a0 = u64::from_le_bytes(self.0[0..8].try_into().unwrap()) as u128;
        let a1 = u64::from_le_bytes(self.0[8..16].try_into().unwrap()) as u128;
        let a2 = u64::from_le_bytes(self.0[16..24].try_into().unwrap()) as u128;
        let a3 = u64::from_le_bytes(self.0[24..32].try_into().unwrap()) as u128;

        let b0 = u64::from_le_bytes(rhs.0[0..8].try_into().unwrap()) as u128;
        let b1 = u64::from_le_bytes(rhs.0[8..16].try_into().unwrap()) as u128;
        let b2 = u64::from_le_bytes(rhs.0[16..24].try_into().unwrap()) as u128;
        let b3 = u64::from_le_bytes(rhs.0[24..32].try_into().unwrap()) as u128;

        let a = [a0, a1, a2, a3];
        let b = [b0, b1, b2, b3];
        let mut prod = [0u128; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let cur = prod[i + j] + a[i] * b[j] + carry;
                prod[i + j] = cur & 0xffff_ffff_ffff_ffff;
                carry = cur >> 64;
            }
            prod[i + 4] += carry;
        }
        Self(reduce_512_limbs_mod_l(prod))
    }
}

/// 3-step branchless Barrett/Montgomery-style folding modulo `l = 2^252 + L_LO` (`2^252 == -L_LO mod l`).
#[inline]
fn reduce_512_limbs_mod_l(limbs: [u128; 8]) -> [u8; 32] {
    const M64: u128 = 0xffff_ffff_ffff_ffff;
    const M64_I: i128 = 0xffff_ffff_ffff_ffff;
    const M60_I: i128 = (1i128 << 60) - 1;
    const L0: u128 = L_LO & M64;
    const L1: u128 = L_LO >> 64;
    const L0_I: i128 = L0 as i128;
    const L1_I: i128 = L1 as i128;

    let w = [
        limbs[0] as u64,
        limbs[1] as u64,
        limbs[2] as u64,
        limbs[3] as u64,
        limbs[4] as u64,
        limbs[5] as u64,
        limbs[6] as u64,
        limbs[7] as u64,
    ];

    // Step 1: Fold bits 252..512 (`< 2^260`) -> result magnitude `< 2^385`.
    let q0 = (w[3] >> 60) | (w[4] << 4);
    let q1 = (w[4] >> 60) | (w[5] << 4);
    let q2 = (w[5] >> 60) | (w[6] << 4);
    let q3 = (w[6] >> 60) | (w[7] << 4);
    let q4 = w[7] >> 60;

    let mut s = [0i128; 7];
    s[0] = w[0] as i128;
    s[1] = w[1] as i128;
    s[2] = w[2] as i128;
    s[3] = (w[3] as i128) & M60_I;

    macro_rules! sub_u64_mul_l {
        ($base:expr, $q:expr) => {{
            let q_u = $q as u128;
            let p0 = q_u * L0;
            let p1 = q_u * L1;
            s[$base] -= (p0 & M64) as i128;
            s[$base + 1] -= ((p0 >> 64) + (p1 & M64)) as i128;
            s[$base + 2] -= (p1 >> 64) as i128;
        }};
    }

    sub_u64_mul_l!(0, q0);
    sub_u64_mul_l!(1, q1);
    sub_u64_mul_l!(2, q2);
    sub_u64_mul_l!(3, q3);
    sub_u64_mul_l!(4, q4);

    for i in 0..6 {
        let c = s[i] >> 64;
        s[i] &= M64_I;
        s[i + 1] += c;
    }

    // Step 2: Fold bits 252..385 (`r0, r1 in [0, 2^64)`, `r2 in [-48, 15]`) -> magnitude `< 2^258`.
    let r0 = ((s[3] >> 60) | ((s[4] & M60_I) << 4)) as u64;
    let r1 = ((s[4] >> 60) | ((s[5] & M60_I) << 4)) as u64;
    let r2 = (s[5] >> 60) + (s[6] << 4);
    s[3] &= M60_I;
    s[4] = 0;
    s[5] = 0;
    s[6] = 0;

    sub_u64_mul_l!(0, r0);
    sub_u64_mul_l!(1, r1);
    let p2_0 = r2 * L0_I;
    let p2_1 = r2 * L1_I;
    s[2] -= p2_0 & M64_I;
    s[3] -= (p2_0 >> 64) + (p2_1 & M64_I);
    s[4] -= p2_1 >> 64;

    for i in 0..4 {
        let c = s[i] >> 64;
        s[i] &= M64_I;
        s[i + 1] += c;
    }

    // Step 3: Fold remaining bits >= 252 (`m0 in [-32, 31]`) -> result strictly in `(-l, 2*l)`.
    let m0 = (s[3] >> 60) + (s[4] << 4);
    s[3] &= M60_I;
    let pm_0 = m0 * L0_I;
    let pm_1 = m0 * L1_I;
    s[0] -= pm_0 & M64_I;
    s[1] -= (pm_0 >> 64) + (pm_1 & M64_I);
    s[2] -= pm_1 >> 64;

    for i in 0..3 {
        let c = s[i] >> 64;
        s[i] &= M64_I;
        s[i + 1] += c;
    }

    // Branchless final normalization into `[0, l)`.
    let lo = (s[0] as u128) | ((s[1] as u128) << 64);
    let hi_signed = s[2] + (s[3] << 64);
    let neg_mask = (hi_signed >> 127) as u128;
    let (lo1, c1) = lo.overflowing_add(L_LO & neg_mask);
    let hi1 = (hi_signed as u128)
        .wrapping_add(L_HI & neg_mask)
        .wrapping_add(c1 as u128);

    let (sub_lo, b1) = lo1.overflowing_sub(L_LO);
    let (sub_hi, b2) = hi1.overflowing_sub(L_HI.wrapping_add(b1 as u128));
    let keep_mask = (b2 as u128).wrapping_neg();
    let final_lo = (sub_lo & !keep_mask) | (lo1 & keep_mask);
    let final_hi = (sub_hi & !keep_mask) | (hi1 & keep_mask);

    u128_pair_to_bytes32(final_lo, final_hi)
}

#[inline]
fn bytes32_to_u128_pair(b: &[u8; 32]) -> (u128, u128) {
    let lo = u128::from_le_bytes(b[0..16].try_into().unwrap());
    let hi = u128::from_le_bytes(b[16..32].try_into().unwrap());
    (lo, hi)
}

#[inline]
fn u128_pair_to_bytes32(lo: u128, hi: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..16].copy_from_slice(&lo.to_le_bytes());
    out[16..32].copy_from_slice(&hi.to_le_bytes());
    out
}

#[inline]
fn recode_radix16_signed(bytes: &[u8; 32]) -> ([i8; 64], u64) {
    let mut digits = [0i8; 64];
    for i in 0..32 {
        digits[2 * i] = (bytes[i] & 0x0f) as i8;
        digits[2 * i + 1] = (bytes[i] >> 4) as i8;
    }
    let mut carry = 0i8;
    for d in &mut digits {
        *d += carry;
        carry = (*d + 8) >> 4;
        *d -= carry << 4;
    }
    (digits, carry as u64)
}

#[inline]
fn select_niels_ct(row: &[AffineNielsPoint; 8], signed_digit: i8) -> AffineNielsPoint {
    let sign_mask = (signed_digit >> 7) as u8;
    let abs_d = ((signed_digit as u8) ^ sign_mask).wrapping_sub(sign_mask);
    let mut chosen = AffineNielsPoint::identity();
    for idx in 1u8..=8u8 {
        let diff = (idx ^ abs_d) as u16;
        let eq_bit = (diff.wrapping_sub(1) >> 15) as u64;
        let mut cand = row[(idx - 1) as usize];
        sel25519(&mut chosen.y_plus_x, &mut cand.y_plus_x, eq_bit);
        sel25519(&mut chosen.y_minus_x, &mut cand.y_minus_x, eq_bit);
        sel25519(&mut chosen.xy2d, &mut cand.xy2d, eq_bit);
    }
    let neg_bit = (sign_mask & 1) as u64;
    sel25519(&mut chosen.y_plus_x, &mut chosen.y_minus_x, neg_bit);
    let mut neg_xy2d = fe_neg(&chosen.xy2d);
    sel25519(&mut chosen.xy2d, &mut neg_xy2d, neg_bit);
    chosen
}

impl PositionalNielsTable {
    fn new(base: &EdwardsPoint) -> Box<Self> {
        let mut pts = Vec::with_capacity(64 * 8 + 1);
        let mut row_base = *base;
        for _ in 0..64 {
            let p1 = row_base;
            let p2 = p1.double();
            let p3 = p2 + p1;
            let p4 = p2.double();
            let p5 = p4 + p1;
            let p6 = p3.double();
            let p7 = p6 + p1;
            let p8 = p4.double();
            pts.extend_from_slice(&[p1, p2, p3, p4, p5, p6, p7, p8]);
            row_base = p8.double();
        }
        pts.push(row_base);

        let mut zs: Vec<Fe25519> = pts.iter().map(|p| p.z).collect();
        fe_batch_inv(&mut zs);
        let d2 = &curve_consts().d2;

        let to_niels = |pt: &EdwardsPoint, inv_z: &Fe25519| -> AffineNielsPoint {
            let x = fe_mul(&pt.x, inv_z);
            let y = fe_mul(&pt.y, inv_z);
            AffineNielsPoint {
                y_plus_x: fe_add_reduced(&y, &x),
                y_minus_x: fe_sub_reduced(&y, &x),
                xy2d: fe_mul(&fe_mul(&x, &y), d2),
            }
        };

        let mut windows = [[AffineNielsPoint::identity(); 8]; 64];
        for (k, row) in windows.iter_mut().enumerate() {
            for (j, slot) in row.iter_mut().enumerate() {
                let idx = k * 8 + j;
                *slot = to_niels(&pts[idx], &zs[idx]);
            }
        }
        let carry_256 = to_niels(&pts[512], &zs[512]);
        Box::new(Self { windows, carry_256 })
    }

    fn mul_ct(&self, scalar: &Scalar) -> EdwardsPoint {
        let (digits, carry) = recode_radix16_signed(&scalar.0);
        let mut acc = EdwardsPoint::identity();
        for (k, &d) in digits.iter().enumerate() {
            let chosen = select_niels_ct(&self.windows[k], d);
            acc = acc.add_niels(&chosen);
        }
        let mut carry_pt = AffineNielsPoint::identity();
        let mut cand = self.carry_256;
        sel25519(&mut carry_pt.y_plus_x, &mut cand.y_plus_x, carry);
        sel25519(&mut carry_pt.y_minus_x, &mut cand.y_minus_x, carry);
        sel25519(&mut carry_pt.xy2d, &mut cand.xy2d, carry);
        acc.add_niels(&carry_pt)
    }

    fn mul_u64_ct(&self, value: u64) -> EdwardsPoint {
        let mut digits = [0i8; 16];
        let b = value.to_le_bytes();
        for i in 0..8 {
            digits[2 * i] = (b[i] & 0x0f) as i8;
            digits[2 * i + 1] = (b[i] >> 4) as i8;
        }
        let mut carry = 0i8;
        for d in &mut digits {
            *d += carry;
            carry = (*d + 8) >> 4;
            *d -= carry << 4;
        }
        let mut acc = EdwardsPoint::identity();
        for (k, &d) in digits.iter().enumerate() {
            let chosen = select_niels_ct(&self.windows[k], d);
            acc = acc.add_niels(&chosen);
        }
        let c_u64 = carry as u64;
        let mut carry_pt = AffineNielsPoint::identity();
        let mut cand = self.windows[16][0];
        sel25519(&mut carry_pt.y_plus_x, &mut cand.y_plus_x, c_u64);
        sel25519(&mut carry_pt.y_minus_x, &mut cand.y_minus_x, c_u64);
        sel25519(&mut carry_pt.xy2d, &mut cand.xy2d, c_u64);
        acc.add_niels(&carry_pt)
    }
}

/// Extended Twisted Edwards point `(X : Y : Z : T)` on Curve25519 (`x = X/Z, y = Y/Z, x*y = T/Z`).
#[derive(Clone, Copy, Debug)]
pub struct EdwardsPoint {
    x: Fe25519,
    y: Fe25519,
    z: Fe25519,
    t: Fe25519,
}

impl PartialEq for EdwardsPoint {
    /// Constant-time projective equality `X1*Z2 == X2*Z1 && Y1*Z2 == Y2*Z1` (`4M + 0 inv`).
    fn eq(&self, other: &Self) -> bool {
        let xz1 = pack25519(&fe_mul(&self.x, &other.z));
        let xz2 = pack25519(&fe_mul(&other.x, &self.z));
        let yz1 = pack25519(&fe_mul(&self.y, &other.z));
        let yz2 = pack25519(&fe_mul(&other.y, &self.z));
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= (xz1[i] ^ xz2[i]) | (yz1[i] ^ yz2[i]);
        }
        diff == 0
    }
}

impl Eq for EdwardsPoint {}

impl EdwardsPoint {
    /// Neutral identity element `(0, 1)`.
    #[inline]
    pub const fn identity() -> Self {
        Self {
            x: fe_zero(),
            y: fe_one(),
            z: fe_one(),
            t: fe_zero(),
        }
    }

    /// RFC 8032 Curve25519 basepoint `B` (`y = 4/5 mod p`, positive even `x`).
    #[inline]
    pub fn basepoint_b() -> Self {
        generators().b
    }

    /// Cached 4-bit lookup table for RFC 8032 basepoint `B`.
    #[inline]
    pub fn basepoint_table() -> &'static PrecomputedPointTable {
        &generators().b_table
    }

    /// Cached 4-bit lookup table for Pedersen generator `H`.
    #[inline]
    pub fn pedersen_h_table() -> &'static PrecomputedPointTable {
        &generators().h_table
    }

    /// Constant-time scalar multiplication `scalar * B` using the 64-window positional Niels table (`0` doublings).
    #[inline]
    pub fn mul_basepoint_ct(scalar: &Scalar) -> Self {
        generators().b_pos.mul_ct(scalar)
    }

    /// Constant-time scalar multiplication `scalar * H` using the 64-window positional Niels table (`0` doublings).
    #[inline]
    pub fn mul_pedersen_h_ct(scalar: &Scalar) -> Self {
        generators().h_pos.mul_ct(scalar)
    }

    /// Constant-time Pedersen commitment `value * B + blinding * H` using positional Niels tables.
    #[inline]
    pub fn commit_pedersen_ct(value: u64, blinding: &Scalar) -> Self {
        let gens = generators();
        gens.b_pos.mul_u64_ct(value) + gens.h_pos.mul_ct(blinding)
    }

    /// Constant-time double-base scalar multiplication `a * B + b * H` using positional Niels tables.
    #[inline]
    pub fn mul_double_ct(a: &Scalar, b: &Scalar) -> Self {
        let gens = generators();
        gens.b_pos.mul_ct(a) + gens.h_pos.mul_ct(b)
    }

    /// Batch RFC 8032 compression of `pts` using a single Montgomery inversion (`fe_batch_inv`).
    pub fn batch_to_bytes(pts: &[Self]) -> Vec<[u8; 32]> {
        if pts.is_empty() {
            return Vec::new();
        }
        if pts.len() == 1 {
            return vec![pts[0].to_bytes()];
        }
        let mut zs: Vec<Fe25519> = pts.iter().map(|p| p.z).collect();
        fe_batch_inv(&mut zs);
        let mut out = Vec::with_capacity(pts.len());
        for (p, inv_z) in pts.iter().zip(zs.iter()) {
            let x = pack25519(&fe_mul(&p.x, inv_z));
            let mut y = pack25519(&fe_mul(&p.y, inv_z));
            y[31] |= (x[0] & 1) << 7;
            out.push(y);
        }
        out
    }

    /// Nothing-Up-My-Sleeve second Pedersen generator `H = 8 * HashToCurve("XCR.PEDERSEN.H.V1")`
    /// with unknown discrete logarithm relative to `B`.
    #[inline]
    pub fn pedersen_generator_h() -> Self {
        generators().h
    }

    fn compute_basepoint_b() -> Self {
        let mut four = fe_zero();
        four[0] = 4;
        let mut five = fe_zero();
        five[0] = 5;
        let y = fe_mul(&four, &fe_inv(&five));
        let mut compressed = pack25519(&y);
        compressed[31] &= 0x7f;
        Self::from_bytes(&compressed).expect("RFC 8032 basepoint B is valid")
    }

    fn compute_generator_h() -> Self {
        for ctr in 0u32..256 {
            let candidate = domain_hash("XCR.PEDERSEN.H.V1", &[&ctr.to_le_bytes()]).0;
            if let Some(pt) = Self::from_bytes(&candidate) {
                let prime_pt = pt.double().double().double();
                if prime_pt != Self::identity() {
                    return prime_pt;
                }
            }
        }
        unreachable!("Hash-to-curve finds valid Edwards point within 256 tries")
    }

    #[inline]
    fn double_xyz(&self) -> (Fe25519, Fe25519, Fe25519) {
        let a = fe_sq(&self.x);
        let b = fe_sq(&self.y);
        let z2 = fe_sq(&self.z);
        let c = fe_add_lazy(&z2, &z2);
        let xy = fe_add_lazy(&self.x, &self.y);
        let a_plus_b = fe_add_lazy(&a, &b);
        let e = fe_sub_lazy4(&fe_sq(&xy), &a_plus_b);
        let g = fe_sub_lazy(&b, &a);
        let f = fe_sub_lazy4(&g, &c);
        let h = fe_sub_lazy4(&fe_zero(), &a_plus_b);
        (fe_mul(&e, &f), fe_mul(&g, &h), fe_mul(&f, &g))
    }

    /// Dedicated `dbl-2008-hwcd` Twisted Edwards point doubling (`4M + 4S`, ~2.3x faster than generic `add`).
    #[inline]
    pub fn double(&self) -> Self {
        let a = fe_sq(&self.x);
        let b = fe_sq(&self.y);
        let z2 = fe_sq(&self.z);
        let c = fe_add_lazy(&z2, &z2);
        let xy = fe_add_lazy(&self.x, &self.y);
        let a_plus_b = fe_add_lazy(&a, &b);
        let e = fe_sub_lazy4(&fe_sq(&xy), &a_plus_b);
        let g = fe_sub_lazy(&b, &a);
        let f = fe_sub_lazy4(&g, &c);
        let h = fe_sub_lazy4(&fe_zero(), &a_plus_b);
        Self {
            x: fe_mul(&e, &f),
            y: fe_mul(&g, &h),
            z: fe_mul(&f, &g),
            t: fe_mul(&e, &h),
        }
    }

    /// Performs 4 consecutive doublings (`16 * self`), skipping unused `T` computation on intermediate steps.
    #[inline]
    pub fn double_4(&self) -> Self {
        let (x1, y1, z1) = self.double_xyz();
        let p1 = Self {
            x: x1,
            y: y1,
            z: z1,
            t: fe_zero(),
        };
        let (x2, y2, z2) = p1.double_xyz();
        let p2 = Self {
            x: x2,
            y: y2,
            z: z2,
            t: fe_zero(),
        };
        let (x3, y3, z3) = p2.double_xyz();
        let p3 = Self {
            x: x3,
            y: y3,
            z: z3,
            t: fe_zero(),
        };
        p3.double()
    }

    /// Multiplies `self` by the exact Curve25519 prime subgroup order
    /// `l = 2^252 + 27742317777372353535851937790883648493`.
    ///
    /// Exploits the 124 consecutive zero bits `[128..=251]` of `l` (skipping intermediate `T`
    /// coordinates) followed by 32 4-bit windows over `L_LO`.
    fn mul_by_l(&self) -> Self {
        let mut tbl = [Self::identity(); 16];
        tbl[1] = *self;
        tbl[2] = self.double();
        for i in 3..16 {
            tbl[i] = tbl[i - 1] + *self;
        }

        let mut p = *self;
        for _ in 0..123 {
            let (nx, ny, nz) = p.double_xyz();
            p = Self {
                x: nx,
                y: ny,
                z: nz,
                t: fe_zero(),
            };
        }
        let mut acc = p.double();

        for nib_idx in (0..32).rev() {
            acc = acc.double_4();
            let nib = ((L_LO >> (nib_idx * 4)) & 0x0f) as usize;
            if nib != 0 {
                acc = acc + tbl[nib];
            }
        }
        acc
    }

    /// Returns `true` iff `self` lies in the Curve25519 prime-order subgroup (`[l]P == O`),
    /// i.e., `self` has zero 8-torsion component (`identity` and all order-`l` points return `true`;
    /// all non-zero 8-torsion points `T` and mixed points `P + T` return `false`).
    #[inline]
    pub fn is_torsion_free(&self) -> bool {
        self.mul_by_l() == Self::identity()
    }

    /// Returns `true` iff `self` belongs to the 8-torsion cofactor subgroup (`[8]P == O`).
    #[inline]
    pub fn is_small_order(&self) -> bool {
        self.double().double().double() == Self::identity()
    }

    /// Returns `true` iff `self` has exact prime order `l` (`[8]P != O` and `[l]P == O`).
    #[inline]
    pub fn is_prime_order(&self) -> bool {
        *self != Self::identity() && self.is_torsion_free()
    }

    #[inline]
    pub(crate) fn add_niels(&self, rhs: &AffineNielsPoint) -> Self {
        let a = fe_mul(&fe_sub_lazy(&self.y, &self.x), &rhs.y_minus_x);
        let b = fe_mul(&fe_add_lazy(&self.y, &self.x), &rhs.y_plus_x);
        let c = fe_mul(&self.t, &rhs.xy2d);
        let d = fe_add_lazy(&self.z, &self.z);
        let e = fe_sub_lazy(&b, &a);
        let f = fe_sub_lazy(&d, &c);
        let g = fe_add_lazy(&d, &c);
        let h = fe_add_lazy(&b, &a);
        Self {
            x: fe_mul(&e, &f),
            y: fe_mul(&g, &h),
            z: fe_mul(&f, &g),
            t: fe_mul(&e, &h),
        }
    }

    /// Constant-time point selection `bit == 1 ? p1 : p0` (`bit in {0, 1}`).
    #[inline]
    pub fn ct_select(p0: &Self, p1: &Self, bit: u64) -> Self {
        let mut out = *p0;
        let mut cand = *p1;
        sel25519(&mut out.x, &mut cand.x, bit);
        sel25519(&mut out.y, &mut cand.y, bit);
        sel25519(&mut out.z, &mut cand.z, bit);
        sel25519(&mut out.t, &mut cand.t, bit);
        out
    }

    /// RFC 8032 32-byte compressed Edwards point encoding (`y` + `x_0` sign bit in bit 255).
    pub fn to_bytes(&self) -> [u8; 32] {
        let inv_z = fe_inv(&self.z);
        let x = pack25519(&fe_mul(&self.x, &inv_z));
        let mut y = pack25519(&fe_mul(&self.y, &inv_z));
        y[31] |= (x[0] & 1) << 7;
        y
    }

    /// RFC 8032 Section 5.1.3 point decompression using combined inverse-square-root
    /// `x = u * v^3 * (u * v^7)^((p - 5) / 8)` (`0` field inversions).
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let sign = (bytes[31] >> 7) & 1;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y = unpack25519(&y_bytes);
        // Reject non-canonical `y >= p`:
        if pack25519(&y) != y_bytes {
            return None;
        }

        let consts = curve_consts();
        let y2 = fe_sq(&y);
        let u = fe_sub_reduced(&y2, &fe_one()); // y^2 - 1
        let v = fe_add_reduced(&fe_mul(&consts.d, &y2), &fe_one()); // d*y^2 + 1

        let v2 = fe_sq(&v);
        let v3 = fe_mul(&v2, &v);
        let uv3 = fe_mul(&u, &v3);
        let uv7 = fe_mul(&uv3, &fe_sq(&v2));
        let mut x = fe_mul(&uv3, &pow_2_252_minus_3(&uv7));

        let check = pack25519(&fe_mul(&v, &fe_sq(&x)));
        let u_packed = pack25519(&u);
        if check != u_packed {
            let neg_u_packed = pack25519(&fe_neg(&u));
            if check == neg_u_packed {
                x = fe_mul(&x, &consts.sqrt_m1);
            } else {
                return None;
            }
        }

        let x_packed = pack25519(&x);
        if x_packed == [0u8; 32] && sign == 1 {
            return None;
        }
        if (x_packed[0] & 1) != sign {
            x = fe_neg(&x);
        }

        let t = fe_mul(&x, &y);
        Some(Self {
            x,
            y,
            z: fe_one(),
            t,
        })
    }

    /// Strict decode for zero-knowledge and commitment protocols (XCR-20): accepts only the
    /// canonical encoding of a point in the prime-order subgroup (`[l]P == O`).
    ///
    /// Refuses, in addition to everything [`Self::from_bytes`] refuses (`y >= p`, `x == 0` with
    /// the sign bit set, `y` off the curve):
    /// - every non-zero 8-torsion point (orders 2, 4, 8), and
    /// - every mixed point `P + T` with a non-zero torsion component `T`.
    ///
    /// Because a canonical encoding is unique and the prime-order subgroup has no torsion, two
    /// accepted 32-byte strings that differ always decode to different group elements, so a
    /// commitment or proof point cannot be re-encoded (malleated) into a fresh byte string that
    /// still verifies. The identity is accepted: it is the subgroup's neutral element and has
    /// exactly one canonical encoding.
    pub fn from_bytes_torsion_free(bytes: &[u8; 32]) -> Option<Self> {
        Self::from_bytes(bytes).filter(Self::is_torsion_free)
    }
}

impl Add for EdwardsPoint {
    type Output = Self;

    /// Strongly unified Hisil-Wong-Carter-Dawson (`add-2008-hwcd`) extended Twisted Edwards addition.
    #[inline]
    fn add(self, rhs: Self) -> Self::Output {
        let d2 = &curve_consts().d2;
        let a = fe_mul(&fe_sub_lazy(&self.y, &self.x), &fe_sub_lazy(&rhs.y, &rhs.x));
        let b = fe_mul(&fe_add_lazy(&self.y, &self.x), &fe_add_lazy(&rhs.y, &rhs.x));
        let c = fe_mul(&fe_mul(&self.t, d2), &rhs.t);
        let z_mul = fe_mul(&self.z, &rhs.z);
        let d = fe_add_lazy(&z_mul, &z_mul);
        let e = fe_sub_lazy(&b, &a);
        let f = fe_sub_lazy(&d, &c);
        let g = fe_add_lazy(&d, &c);
        let h = fe_add_lazy(&b, &a);
        Self {
            x: fe_mul(&e, &f),
            y: fe_mul(&g, &h),
            z: fe_mul(&f, &g),
            t: fe_mul(&e, &h),
        }
    }
}

impl Neg for EdwardsPoint {
    type Output = Self;

    #[inline]
    fn neg(self) -> Self::Output {
        Self {
            x: fe_neg(&self.x),
            y: self.y,
            z: self.z,
            t: fe_neg(&self.t),
        }
    }
}

impl Sub for EdwardsPoint {
    type Output = Self;

    #[inline]
    fn sub(self, rhs: Self) -> Self::Output {
        self + (-rhs)
    }
}

impl Mul<&EdwardsPoint> for Scalar {
    type Output = EdwardsPoint;

    /// Constant-time 4-bit windowed scalar multiplication: scans all 16 table slots with branchless
    /// arithmetic masks (`sel25519`) and executes strongly unified `add-2008-hwcd` on every nibble
    /// (including `nibble == 0`), preventing cache-timing and branch-prediction side channels.
    fn mul(self, point: &EdwardsPoint) -> Self::Output {
        let mut table = [EdwardsPoint::identity(); 16];
        table[1] = *point;
        table[2] = point.double();
        for i in 3..16 {
            table[i] = table[i - 1] + *point;
        }

        let mut acc = EdwardsPoint::identity();
        for &byte in self.0.iter().rev() {
            for nibble in [byte >> 4, byte & 0x0f] {
                acc = acc.double_4();
                let chosen = ct_select_point(&table, nibble);
                acc = acc + chosen;
            }
        }
        acc
    }
}

fn ct_select_point(table: &[EdwardsPoint; 16], target: u8) -> EdwardsPoint {
    let mut acc = EdwardsPoint::identity();
    for (idx, candidate) in table.iter().enumerate().skip(1) {
        let diff = (idx as u8 ^ target) as u16;
        let eq_bit = (diff.wrapping_sub(1) >> 15) as u64;
        let mut cand = *candidate;
        sel25519(&mut acc.x, &mut cand.x, eq_bit);
        sel25519(&mut acc.y, &mut cand.y, eq_bit);
        sel25519(&mut acc.z, &mut cand.z, eq_bit);
        sel25519(&mut acc.t, &mut cand.t, eq_bit);
    }
    acc
}

/// Precomputed 4-bit lookup table (`[0*P, 1*P, ..., 15*P]`) for fast fixed-base & Straus MSM operations.
#[derive(Clone, Copy, Debug)]
pub struct PrecomputedPointTable(pub [EdwardsPoint; 16]);

impl PrecomputedPointTable {
    pub fn new(point: &EdwardsPoint) -> Self {
        let mut table = [EdwardsPoint::identity(); 16];
        table[1] = *point;
        table[2] = point.double();
        for i in 3..16 {
            table[i] = table[i - 1] + *point;
        }
        Self(table)
    }

    /// Constant-time 4-bit windowed scalar multiplication using a cached table (for secret witnesses).
    pub fn mul_ct(&self, scalar: &Scalar) -> EdwardsPoint {
        let mut acc = EdwardsPoint::identity();
        for &byte in scalar.0.iter().rev() {
            for nibble in [byte >> 4, byte & 0x0f] {
                acc = acc.double_4();
                acc = acc + ct_select_point(&self.0, nibble);
            }
        }
        acc
    }

    /// Constant-time shared-doubling Multi-Scalar Multiplication (`sum_i s_i * F_i`) over cached
    /// fixed-base 4-bit tables for secret blinding scalars (scans all 16 table entries via
    /// branchless `sel25519` masks and executes strongly unified `add-2008-hwcd` on every nibble).
    pub fn mul_ct_msm(terms: &[(Scalar, &Self)]) -> EdwardsPoint {
        if terms.is_empty() {
            return EdwardsPoint::identity();
        }
        let mut acc = EdwardsPoint::identity();
        for byte_idx in (0..32).rev() {
            for shift in [4u8, 0u8] {
                acc = acc.double_4();
                for &(ref scalar, tbl) in terms {
                    let nibble = (scalar.0[byte_idx] >> shift) & 0x0f;
                    acc = acc + ct_select_point(&tbl.0, nibble);
                }
            }
        }
        acc
    }
}

impl EdwardsPoint {
    /// Straus shared-doubling Multi-Scalar Multiplication (`sum_i s_i * F_i + sum_j d_j * D_j`) for
    /// public verification equations. Shares a single 256-doubling pass across all bases!
    pub fn vartime_multiscalar_mul_with_tables(
        fixed: &[(Scalar, &PrecomputedPointTable)],
        dynamic: &[(Scalar, EdwardsPoint)],
    ) -> Self {
        if dynamic.len() <= 16 {
            let mut stack_dyn = [(Scalar::ZERO, PrecomputedPointTable([Self::identity(); 16])); 16];
            let mut dyn_len = 0usize;
            for &(s, p) in dynamic {
                if s != Scalar::ZERO {
                    stack_dyn[dyn_len] = (s, PrecomputedPointTable::new(&p));
                    dyn_len += 1;
                }
            }
            return Self::straus_eval(fixed, &stack_dyn[..dyn_len]);
        }

        let dyn_tables: Vec<(Scalar, PrecomputedPointTable)> = dynamic
            .iter()
            .filter(|(s, _)| *s != Scalar::ZERO)
            .map(|(s, p)| (*s, PrecomputedPointTable::new(p)))
            .collect();
        Self::straus_eval(fixed, &dyn_tables)
    }

    fn straus_eval(
        fixed: &[(Scalar, &PrecomputedPointTable)],
        dyn_tables: &[(Scalar, PrecomputedPointTable)],
    ) -> Self {
        let mut acc = Self::identity();
        let mut started = false;

        for byte_idx in (0..32).rev() {
            for shift in [4u8, 0u8] {
                if started {
                    acc = acc.double_4();
                }
                for (scalar, tbl) in fixed {
                    let nib = ((scalar.0[byte_idx] >> shift) & 0x0f) as usize;
                    if nib != 0 {
                        acc = if started {
                            acc + tbl.0[nib]
                        } else {
                            started = true;
                            tbl.0[nib]
                        };
                    }
                }
                for (scalar, tbl) in dyn_tables {
                    let nib = ((scalar.0[byte_idx] >> shift) & 0x0f) as usize;
                    if nib != 0 {
                        acc = if started {
                            acc + tbl.0[nib]
                        } else {
                            started = true;
                            tbl.0[nib]
                        };
                    }
                }
            }
        }
        acc
    }
}

/// Produces a deterministic 64-byte Curve25519 Schnorr signature `(R_bytes || s_bytes)` proving
/// knowledge of `secret` such that `(secret * B).to_bytes() == *pub_bytes`.
pub fn schnorr_sign(secret: &Scalar, pub_bytes: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let mut nonce_r = Scalar::hash_from_parts(
        "XCR.SCHNORR.NONCE.V1",
        &[secret.as_bytes(), pub_bytes, message],
    );
    let r_bytes = EdwardsPoint::mul_basepoint_ct(&nonce_r).to_bytes();
    let e = Scalar::hash_from_parts("XCR.SCHNORR.CHAL.V1", &[&r_bytes, pub_bytes, message]);
    let s = nonce_r + (e * *secret);
    crate::zeroize_bytes(&mut nonce_r.0);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(s.as_bytes());
    sig
}

/// Produces a **hedged** 64-byte Curve25519 Schnorr signature mixing `secret`, `pub_bytes`,
/// `message`, and 32 bytes of fresh entropy (`aux_rand`).
///
/// Defends simultaneously against:
/// 1. **VM-snapshot / broken-RNG nonce reuse:** even if `aux_rand` repeats identically across two
///    different messages (`m1 != m2`), binding `secret` and `message` keeps `nonce_r` unique.
/// 2. **Physical fault-injection / Rowhammer glitches:** even if `message` is signed twice under a
///    transient fault, fresh `aux_rand` prevents differential nonce-cancellation key recovery.
pub fn schnorr_sign_hedged(
    secret: &Scalar,
    pub_bytes: &[u8; 32],
    message: &[u8],
    aux_rand: &[u8; 32],
) -> [u8; 64] {
    let mut nonce_r = Scalar::hash_from_parts(
        "XCR.SCHNORR.HEDGED.V1",
        &[secret.as_bytes(), pub_bytes, message, aux_rand],
    );
    let r_bytes = EdwardsPoint::mul_basepoint_ct(&nonce_r).to_bytes();
    let e = Scalar::hash_from_parts("XCR.SCHNORR.CHAL.V1", &[&r_bytes, pub_bytes, message]);
    let s = nonce_r + (e * *secret);
    crate::zeroize_bytes(&mut nonce_r.0);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(s.as_bytes());
    sig
}

/// Verifies a 64-byte Curve25519 Schnorr signature (`s * B - e * PK == R`) via Straus MSM,
/// rejecting any `pk` or `R` outside the prime-order subgroup (`!is_torsion_free()`).
pub fn schnorr_verify(pub_bytes: &[u8; 32], message: &[u8], sig64: &[u8; 64]) -> bool {
    let Some(pk) = EdwardsPoint::from_bytes(pub_bytes) else {
        return false;
    };
    if !pk.is_torsion_free() {
        return false;
    }
    let mut r_arr = [0u8; 32];
    r_arr.copy_from_slice(&sig64[..32]);
    let mut s_arr = [0u8; 32];
    s_arr.copy_from_slice(&sig64[32..]);
    let Some(r_pt) = EdwardsPoint::from_bytes(&r_arr) else {
        return false;
    };
    if !r_pt.is_torsion_free() {
        return false;
    }
    let Some(s) = Scalar::from_canonical_bytes(&s_arr) else {
        return false;
    };
    let e = Scalar::hash_from_parts("XCR.SCHNORR.CHAL.V1", &[&r_arr, pub_bytes, message]);
    let calc_r = EdwardsPoint::vartime_multiscalar_mul_with_tables(
        &[(s, EdwardsPoint::basepoint_table())],
        &[(-e, pk)],
    );
    ct_eq_slice(&calc_r.to_bytes(), &r_arr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_types::Hash32;

    fn legacy_reduce_512_limbs_mod_l(limbs: [u128; 8]) -> [u8; 32] {
        let l_lo_0 = (L_LO & 0xffff_ffff_ffff_ffff) as i128;
        let l_lo_1 = (L_LO >> 64) as i128;
        let mut s = [0i128; 8];
        for i in 0..8 {
            s[i] = limbs[i] as i128;
        }
        for _ in 0..6 {
            for i in 0..7 {
                let c = s[i] >> 64;
                s[i] &= 0xffff_ffff_ffff_ffff;
                s[i + 1] += c;
            }
            for top_idx in (4..=7).rev() {
                let q = s[top_idx];
                if q != 0 {
                    s[top_idx] = 0;
                    let base = top_idx - 4;
                    let q16 = q * 16;
                    let q_lo = q16 & 0xffff_ffff;
                    let q_hi = q16 >> 32;
                    let p0 = q_lo * l_lo_0;
                    let p0_hi = q_hi * l_lo_0;
                    s[base] -= p0 + ((p0_hi & 0xffff_ffff) << 32);
                    s[base + 1] -= p0_hi >> 32;
                    let p1 = q_lo * l_lo_1;
                    let p1_hi = q_hi * l_lo_1;
                    s[base + 1] -= p1 + ((p1_hi & 0xffff_ffff) << 32);
                    s[base + 2] -= p1_hi >> 32;
                }
            }
            let q3 = s[3] >> 60;
            if q3 != 0 {
                s[3] &= (1i128 << 60) - 1;
                let q_lo = q3 & 0xffff_ffff;
                let q_hi = q3 >> 32;
                s[0] -= q_lo * l_lo_0 + (((q_hi * l_lo_0) & 0xffff_ffff) << 32);
                s[1] -= (q_hi * l_lo_0) >> 32;
                s[1] -= q_lo * l_lo_1 + (((q_hi * l_lo_1) & 0xffff_ffff) << 32);
                s[2] -= (q_hi * l_lo_1) >> 32;
            }
        }
        for i in 0..3 {
            let c = s[i] >> 64;
            s[i] &= 0xffff_ffff_ffff_ffff;
            s[i + 1] += c;
        }
        let mut lo = (s[0] as u128) | ((s[1] as u128) << 64);
        let mut hi_signed = s[2] + (s[3] << 64);
        while hi_signed < 0 {
            let (n_lo, carry) = lo.overflowing_add(L_LO);
            lo = n_lo;
            hi_signed += (L_HI as i128) + (carry as i128);
        }
        let mut hi = hi_signed as u128;
        while (hi, lo) >= (L_HI, L_LO) {
            let (n_lo, borrow) = lo.overflowing_sub(L_LO);
            lo = n_lo;
            hi = hi.wrapping_sub(L_HI).wrapping_sub(borrow as u128);
        }
        u128_pair_to_bytes32(lo, hi)
    }

    fn legacy_hash_from_parts(domain: &str, parts: &[&[u8]]) -> Scalar {
        let cap: usize = parts.iter().map(|p| p.len() + 8).sum();
        let mut concat = Vec::with_capacity(cap);
        for p in parts {
            concat.extend_from_slice(&(p.len() as u64).to_le_bytes());
            concat.extend_from_slice(p);
        }
        let lo = domain_hash(domain, &[&[0u8], &concat]).0;
        let hi = domain_hash(domain, &[&[1u8], &concat]).0;
        let mut wide = [0u8; 64];
        wide[..32].copy_from_slice(&lo);
        wide[32..].copy_from_slice(&hi);
        Scalar::from_bytes_mod_order_wide(&wide)
    }

    #[test]
    fn rfc8032_basepoint_and_subgroup_order_l_identity() {
        let b = EdwardsPoint::basepoint_b();
        assert_eq!(
            Hash32(b.to_bytes()).to_hex(),
            "5866666666666666666666666666666666666666666666666666666666666666"
        );

        // (l - 1) * B must equal -B, and ((l - 1)*B + B) == Identity!
        let l_minus_1 = -Scalar::from_u64(1);
        let neg_b = l_minus_1 * &b;
        assert_eq!(neg_b, -b);
        assert_eq!(neg_b + b, EdwardsPoint::identity());

        // Generator H must also vanish at order l (`(l - 1)*H + H == Identity`).
        let h = EdwardsPoint::pedersen_generator_h();
        assert_eq!((l_minus_1 * &h) + h, EdwardsPoint::identity());
    }

    #[test]
    fn scalar_field_distributivity_and_homomorphism() {
        let a = Scalar::hash_from_parts("TEST", &[b"alpha"]);
        let b = Scalar::hash_from_parts("TEST", &[b"beta"]);
        let c = Scalar::hash_from_parts("TEST", &[b"gamma"]);
        assert_eq!((a + b) * c, a * c + b * c);
        assert_eq!(a.square(), a * a);
        assert_eq!(b.square(), b * b);

        let g = EdwardsPoint::basepoint_b();
        assert_eq!((a + b) * &g, (a * &g) + (b * &g));
        assert_eq!(g.double(), g + g);
        assert_eq!(g.double_4(), g.double().double().double().double());

        let tbl_g = PrecomputedPointTable::new(&g);
        let h = EdwardsPoint::pedersen_generator_h();
        let tbl_h = PrecomputedPointTable::new(&h);
        assert_eq!(tbl_g.mul_ct(&a), a * &g);
        assert_eq!(EdwardsPoint::mul_basepoint_ct(&a), a * &g);
        assert_eq!(EdwardsPoint::mul_pedersen_h_ct(&b), b * &h);
        assert_eq!(EdwardsPoint::mul_double_ct(&a, &b), (a * &g) + (b * &h));
        assert_eq!(
            EdwardsPoint::commit_pedersen_ct(u64::MAX, &b),
            (Scalar::from_u64(u64::MAX) * &g) + (b * &h)
        );
        assert_eq!(
            EdwardsPoint::commit_pedersen_ct(0, &Scalar::ZERO),
            EdwardsPoint::identity()
        );

        let pts = [g, h, (a * &g) + (b * &h), EdwardsPoint::identity()];
        let batch_bytes = EdwardsPoint::batch_to_bytes(&pts);
        for (pt, enc) in pts.iter().zip(batch_bytes.iter()) {
            assert_eq!(&pt.to_bytes(), enc);
            assert_eq!(EdwardsPoint::from_bytes(enc).unwrap(), *pt);
        }

        // Reject non-canonical sign=1 on x=0 (`y = 1`, bit 255 = 1):
        let mut bad_zero_x = [0u8; 32];
        bad_zero_x[0] = 1;
        bad_zero_x[31] = 0x80;
        assert!(EdwardsPoint::from_bytes(&bad_zero_x).is_none());

        // Reject non-canonical `y >= p` (`y = p = 2^255 - 19`):
        let mut non_canon_y = [0xffu8; 32];
        non_canon_y[0] = 0xed;
        non_canon_y[31] = 0x7f;
        assert!(EdwardsPoint::from_bytes(&non_canon_y).is_none());

        let msm_res = EdwardsPoint::vartime_multiscalar_mul_with_tables(
            &[(a, &tbl_g), (b, &tbl_h)],
            &[(c, g + h)],
        );
        assert_eq!(msm_res, (a * &g) + (b * &h) + (c * &(g + h)));

        let pk_bytes = (a * &g).to_bytes();
        let sig = schnorr_sign(&a, &pk_bytes, b"claim-stealth-utxo");
        assert!(schnorr_verify(&pk_bytes, b"claim-stealth-utxo", &sig));
        assert!(!schnorr_verify(&pk_bytes, b"forged-msg", &sig));
    }

    #[test]
    fn hash_from_parts_reduce_512_and_batch_invert_are_bit_identical() {
        let long_buf = [0xa7u8; 257];
        let cases: &[(&str, &[&[u8]])] = &[
            ("", &[]),
            ("XCR.EMPTY.PART", &[b""]),
            ("XCR.SCHNORR.NONCE.V1", &[b"sk", b"pk", b"message"]),
            (
                "XCR.MULTI.LARGE.V1",
                &[&long_buf, b"mid", &[], b"tail-0123456789abcdef"],
            ),
        ];
        for &(dom, parts) in cases {
            assert_eq!(
                Scalar::hash_from_parts(dom, parts).0,
                legacy_hash_from_parts(dom, parts).0
            );
        }

        // Edge-case 512-bit reductions: all-zeros, all-ones, single-bit powers of two, and pseudorandom limbs:
        assert_eq!(
            reduce_512_limbs_mod_l([0; 8]),
            legacy_reduce_512_limbs_mod_l([0; 8])
        );
        assert_eq!(
            reduce_512_limbs_mod_l([u64::MAX as u128; 8]),
            legacy_reduce_512_limbs_mod_l([u64::MAX as u128; 8])
        );
        for bit in 0..512usize {
            let mut limbs = [0u128; 8];
            limbs[bit / 64] = 1u128 << (bit % 64);
            assert_eq!(
                reduce_512_limbs_mod_l(limbs),
                legacy_reduce_512_limbs_mod_l(limbs),
                "bit {bit} mismatch"
            );
        }
        // Check exact boundary `l - 1`, `l`, `l + 1`, `2*l - 1`, `2*l`:
        let l_bytes = u128_pair_to_bytes32(L_LO, L_HI);
        for delta in [-2i128, -1, 0, 1, 2] {
            let mut wide = [0u8; 64];
            let (lo, hi) = bytes32_to_u128_pair(&l_bytes);
            let adj_lo = (lo as i128 + delta) as u128;
            wide[0..16].copy_from_slice(&adj_lo.to_le_bytes());
            wide[16..32].copy_from_slice(&hi.to_le_bytes());
            let mut limbs = [0u128; 8];
            for i in 0..8 {
                limbs[i] = u64::from_le_bytes(wide[i * 8..(i + 1) * 8].try_into().unwrap()) as u128;
            }
            assert_eq!(
                reduce_512_limbs_mod_l(limbs),
                legacy_reduce_512_limbs_mod_l(limbs)
            );
        }
        for seed in 0..64u32 {
            let lo = crate::sha256(&seed.to_le_bytes());
            let hi = crate::sha256(&(seed ^ 0xdead_beef).to_le_bytes());
            let mut wide = [0u8; 64];
            wide[..32].copy_from_slice(&lo);
            wide[32..].copy_from_slice(&hi);
            let mut limbs = [0u128; 8];
            for i in 0..8 {
                limbs[i] = u64::from_le_bytes(wide[i * 8..(i + 1) * 8].try_into().unwrap()) as u128;
            }
            assert_eq!(
                reduce_512_limbs_mod_l(limbs),
                legacy_reduce_512_limbs_mod_l(limbs)
            );
        }

        // Verify Scalar::invert and Scalar::batch_invert:
        let one = Scalar::from_u64(1);
        let mut vals: Vec<Scalar> = (1u64..=20)
            .map(|i| Scalar::hash_from_parts("INV.TEST", &[&i.to_le_bytes()]))
            .collect();
        let orig = vals.clone();
        Scalar::batch_invert(&mut vals).unwrap();
        for (x, inv_x) in orig.iter().zip(vals.iter()) {
            assert_eq!(*x * *inv_x, one);
            assert_eq!(x.invert().unwrap(), *inv_x);
        }
        let mut with_zero = vec![orig[0], Scalar::ZERO, orig[1]];
        assert!(Scalar::batch_invert(&mut with_zero).is_none());
    }

    #[test]
    fn torsion_and_prime_order_subgroup_checks() {
        let id = EdwardsPoint::identity();
        assert!(id.is_torsion_free());
        assert!(id.is_small_order());
        assert!(!id.is_prime_order());

        let b = EdwardsPoint::basepoint_b();
        let h = EdwardsPoint::pedersen_generator_h();
        assert!(b.is_torsion_free());
        assert!(!b.is_small_order());
        assert!(b.is_prime_order());
        assert!(h.is_torsion_free());
        assert!(!h.is_small_order());
        assert!(h.is_prime_order());

        // Order-2 torsion point `(0, -1)` (`y = p - 1 = 2^255 - 20`):
        let mut order2_bytes = [0xffu8; 32];
        order2_bytes[0] = 0xec;
        order2_bytes[31] = 0x7f;
        let t2 = EdwardsPoint::from_bytes(&order2_bytes).expect("canonical order-2 point");
        assert_ne!(t2, id);
        assert_eq!(t2.double(), id);
        assert!(t2.is_small_order());
        assert!(!t2.is_torsion_free());
        assert!(!t2.is_prime_order());

        // Order-4 torsion point `(sqrt(-1), 0)` (`y = 0`):
        let t4 = EdwardsPoint::from_bytes(&[0u8; 32]).expect("canonical order-4 point");
        assert_ne!(t4.double(), id);
        assert_eq!(t4.double().double(), id);
        assert!(t4.is_small_order());
        assert!(!t4.is_torsion_free());
        assert!(!t4.is_prime_order());

        // Project curve hash candidates via `[l]P` to obtain a pure order-8 torsion point:
        let t8 = (0u32..128)
            .find_map(|ctr| {
                let raw = domain_hash("TEST.TORSION8", &[&ctr.to_le_bytes()]).0;
                let pt = EdwardsPoint::from_bytes(&raw)?;
                let proj = pt.mul_by_l();
                if proj.double().double() != id && proj.double().double().double() == id {
                    Some(proj)
                } else {
                    None
                }
            })
            .expect("find pure order-8 torsion point");
        assert!(t8.is_small_order());
        assert!(!t8.is_torsion_free());
        assert!(!t8.is_prime_order());

        // Mixed points `B + T` are NOT small-order (`[8](B + T) = [8]B != O`), yet MUST fail
        // both `is_torsion_free` and `is_prime_order`:
        for torsion in [t2, t4, t8] {
            let mixed = b + torsion;
            assert!(!mixed.is_small_order());
            assert!(!mixed.is_torsion_free());
            assert!(!mixed.is_prime_order());
        }

        // XCR-20 strict decode: canonical prime-order-subgroup points round-trip; every torsion
        // point, every mixed `P + T` and every non-canonical encoding is refused.
        for good in [id, b, h, b + h] {
            assert_eq!(
                EdwardsPoint::from_bytes_torsion_free(&good.to_bytes()),
                Some(good)
            );
        }
        for torsion in [t2, t4, t8] {
            assert!(EdwardsPoint::from_bytes_torsion_free(&torsion.to_bytes()).is_none());
            assert!(EdwardsPoint::from_bytes_torsion_free(&(b + torsion).to_bytes()).is_none());
            assert!(EdwardsPoint::from_bytes_torsion_free(&(h + torsion).to_bytes()).is_none());
        }
        // `y = p + 1` is a non-canonical encoding of the identity (`y = 1`):
        let mut non_canon_id = [0xffu8; 32];
        non_canon_id[0] = 0xee;
        non_canon_id[31] = 0x7f;
        assert!(EdwardsPoint::from_bytes(&non_canon_id).is_none());
        assert!(EdwardsPoint::from_bytes_torsion_free(&non_canon_id).is_none());
        // Identity with the sign bit set (`x = 0`, sign 1) is non-canonical:
        let mut neg_zero_id = id.to_bytes();
        neg_zero_id[31] |= 0x80;
        assert!(EdwardsPoint::from_bytes_torsion_free(&neg_zero_id).is_none());
        // Flipping the sign bit of a valid point gives `-P` (still canonical, still accepted):
        let mut neg_b = b.to_bytes();
        neg_b[31] ^= 0x80;
        assert_eq!(EdwardsPoint::from_bytes_torsion_free(&neg_b), Some(-b));

        // Branchless Scalar::neg invariants and mul_ct_msm equivalence:
        assert_eq!(-Scalar::ZERO, Scalar::ZERO);
        let one = Scalar::from_u64(1);
        assert_eq!(-(-one), one);
        assert_eq!(one + (-one), Scalar::ZERO);
        let s1 = Scalar::hash_from_parts("TEST.CT_MSM", &[b"s1"]);
        let s2 = Scalar::hash_from_parts("TEST.CT_MSM", &[b"s2"]);
        assert_eq!(-(-s1), s1);
        assert_eq!(
            PrecomputedPointTable::mul_ct_msm(&[
                (s1, EdwardsPoint::basepoint_table()),
                (s2, EdwardsPoint::pedersen_h_table()),
            ]),
            EdwardsPoint::mul_double_ct(&s1, &s2)
        );

        // schnorr_verify rejects non-torsion-free PK or R even if an order-2 torsion point is added:
        let sk = Scalar::hash_from_parts("TEST.SCHNORR.TORSION", &[b"sk"]);
        let pk_pt = EdwardsPoint::mul_basepoint_ct(&sk);
        let pk_bytes = pk_pt.to_bytes();
        let sig = schnorr_sign(&sk, &pk_bytes, b"msg");
        assert!(schnorr_verify(&pk_bytes, b"msg", &sig));

        let mixed_pk = (pk_pt + t2).to_bytes();
        assert!(!schnorr_verify(&mixed_pk, b"msg", &sig));

        let r_pt = EdwardsPoint::from_bytes(&sig[..32].try_into().unwrap()).unwrap();
        let mut mixed_r_sig = sig;
        mixed_r_sig[..32].copy_from_slice(&(r_pt + t2).to_bytes());
        assert!(!schnorr_verify(&pk_bytes, b"msg", &mixed_r_sig));

        // Hedged Schnorr defends against both fault-injection (same msg, fresh aux) and
        // VM-snapshot RNG replay (constant/zero aux across distinct messages):
        let zero_aux = [0u8; 32];
        let one_aux = [1u8; 32];
        let h_sig_a = schnorr_sign_hedged(&sk, &pk_bytes, b"same-msg", &zero_aux);
        let h_sig_b = schnorr_sign_hedged(&sk, &pk_bytes, b"same-msg", &one_aux);
        assert!(schnorr_verify(&pk_bytes, b"same-msg", &h_sig_a));
        assert!(schnorr_verify(&pk_bytes, b"same-msg", &h_sig_b));
        assert_ne!(h_sig_a[..32], h_sig_b[..32]);

        let snap_1 = schnorr_sign_hedged(&sk, &pk_bytes, b"tx-before-vm-restore", &zero_aux);
        let snap_2 = schnorr_sign_hedged(&sk, &pk_bytes, b"tx-after-vm-restore", &zero_aux);
        assert!(schnorr_verify(&pk_bytes, b"tx-before-vm-restore", &snap_1));
        assert!(schnorr_verify(&pk_bytes, b"tx-after-vm-restore", &snap_2));
        assert_ne!(snap_1[..32], snap_2[..32]);
    }
}
