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

//! The Goldilocks prime field `p = 2^64 - 2^32 + 1` and its cubic extension `Fp[x] / (x^3 - 7)`.
//!
//! The base field holds the execution trace. Verifier challenges (constraint mixing, the
//! out-of-domain point, DEEP and FRI coefficients) are drawn from the 192-bit extension so that
//! the probability of a lucky challenge stays far below 2^-128 for any trace this crate proves.

use core::fmt;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

/// The Goldilocks prime.
pub const P: u64 = 0xFFFF_FFFF_0000_0001;
/// `2^64 mod p`.
const EPSILON: u64 = 0xFFFF_FFFF;
/// Generator of the multiplicative group `Fp*` (also a non-cube, so `x^3 - 7` is irreducible).
pub const GENERATOR: Fp = Fp(7);
/// Largest `k` with `2^k | p - 1`.
pub const TWO_ADICITY: u32 = 32;

/// An element of the Goldilocks field, always stored in canonical form (`< p`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Fp(u64);

impl fmt::Debug for Fp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Reduces a 128-bit value modulo `p`, using `2^64 = 2^32 - 1` and `2^96 = -1 (mod p)`.
#[inline]
pub(crate) const fn reduce128(x: u128) -> u64 {
    let lo = x as u64;
    let hi = (x >> 64) as u64;
    let hi_hi = hi >> 32;
    let hi_lo = hi & EPSILON;
    let (mut t0, borrow) = lo.overflowing_sub(hi_hi);
    if borrow {
        t0 = t0.wrapping_sub(EPSILON);
    }
    let t1 = hi_lo * EPSILON;
    let (mut r, carry) = t0.overflowing_add(t1);
    if carry {
        r = r.wrapping_add(EPSILON);
    }
    if r >= P { r - P } else { r }
}

/// Precomputed primitive `2^k`-th roots of unity in Goldilocks (`k = 0..=32`).
pub const TWO_ADIC_ROOTS: [Fp; (TWO_ADICITY as usize) + 1] = {
    let mut table = [Fp::ONE; (TWO_ADICITY as usize) + 1];
    let root32 = GENERATOR.pow((P - 1) >> TWO_ADICITY);
    table[TWO_ADICITY as usize] = root32;
    let mut k = TWO_ADICITY as usize;
    while k > 0 {
        let next = table[k];
        table[k - 1] = next.mul_const(next);
        k -= 1;
    }
    table
};

impl Fp {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    /// Reduces any `u64` into the field.
    #[inline]
    pub const fn new(v: u64) -> Self {
        Self(if v >= P { v - P } else { v })
    }

    /// The element only if `v` is already canonical (used when decoding proofs).
    #[inline]
    pub const fn from_canonical(v: u64) -> Option<Self> {
        if v < P { Some(Self(v)) } else { None }
    }

    #[inline]
    pub const fn value(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn mul_const(self, rhs: Self) -> Self {
        Self(reduce128(self.0 as u128 * rhs.0 as u128))
    }

    #[inline]
    pub const fn pow(self, mut e: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while e > 0 {
            if e & 1 == 1 {
                acc = acc.mul_const(base);
            }
            base = base.mul_const(base);
            e >>= 1;
        }
        acc
    }

    /// `self^-1`; zero maps to zero.
    #[inline]
    pub const fn inverse(self) -> Self {
        self.pow(P - 2)
    }

    /// A primitive `2^log_n`-th root of unity (`O(1)` lookup in [`TWO_ADIC_ROOTS`]).
    #[inline]
    pub const fn two_adic_root(log_n: u32) -> Self {
        assert!(log_n <= TWO_ADICITY, "domain larger than 2^32");
        TWO_ADIC_ROOTS[log_n as usize]
    }
}

impl Add for Fp {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        let (s, carry) = self.0.overflowing_add(rhs.0);
        if carry {
            Self(s + EPSILON)
        } else if s >= P {
            Self(s - P)
        } else {
            Self(s)
        }
    }
}

impl Sub for Fp {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        if self.0 >= rhs.0 {
            Self(self.0 - rhs.0)
        } else {
            Self(self.0.wrapping_sub(rhs.0).wrapping_add(P))
        }
    }
}

impl Mul for Fp {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(reduce128(self.0 as u128 * rhs.0 as u128))
    }
}

impl Neg for Fp {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        if self.0 == 0 { self } else { Self(P - self.0) }
    }
}

impl AddAssign for Fp {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}
impl SubAssign for Fp {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}
impl MulAssign for Fp {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

/// Arithmetic shared by the base field and the extension, so AIR constraints are written once
/// and evaluated by the prover over `Fp` and by the verifier over [`Fp3`].
pub trait FieldElement:
    Copy
    + Clone
    + Send
    + Sync
    + PartialEq
    + Eq
    + fmt::Debug
    + Default
    + Add<Output = Self>
    + Sub<Output = Self>
    + Mul<Output = Self>
    + Neg<Output = Self>
    + AddAssign
    + SubAssign
    + MulAssign
    + From<Fp>
{
    const ZERO: Self;
    const ONE: Self;
    /// Encoded size in bytes.
    const BYTES: usize;

    fn mul_base(self, b: Fp) -> Self;
    fn inverse(self) -> Self;
    fn write_bytes(&self, out: &mut Vec<u8>);
    fn read_bytes(bytes: &[u8]) -> Option<Self>;

    #[inline]
    fn square(self) -> Self {
        self * self
    }

    fn pow(self, mut e: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while e > 0 {
            if e & 1 == 1 {
                acc *= base;
            }
            base *= base;
            e >>= 1;
        }
        acc
    }
}

impl FieldElement for Fp {
    const ZERO: Self = Fp::ZERO;
    const ONE: Self = Fp::ONE;
    const BYTES: usize = 8;

    #[inline]
    fn mul_base(self, b: Fp) -> Self {
        self * b
    }
    #[inline]
    fn inverse(self) -> Self {
        Fp::inverse(self)
    }
    fn write_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }
    fn read_bytes(bytes: &[u8]) -> Option<Self> {
        Fp::from_canonical(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?))
    }
}

/// The non-residue defining the extension: `x^3 = 7`.
const W: Fp = Fp(7);

/// Precomputed Frobenius coefficients in `GF(p^3) = Fp[w] / (w^3 - 7)`:
/// `FROB_W1 = w^(p - 1) = 7^((p - 1) / 3)` and `FROB_W2 = w^(2(p - 1)) = FROB_W1^2`.
pub const FROB_W1: Fp = W.pow((P - 1) / 3);
pub const FROB_W2: Fp = FROB_W1.mul_const(FROB_W1);

const _: () = {
    assert!(TWO_ADIC_ROOTS[0].0 == 1);
    assert!(TWO_ADIC_ROOTS[1].0 == P - 1);
    assert!(FROB_W1.0 != 1);
    assert!(FROB_W2.0 != 1);
    assert!(FROB_W1.mul_const(FROB_W2).0 == 1);
    assert!(FROB_W1.pow(3).0 == 1);
    assert!(FROB_W2.pow(3).0 == 1);
};

/// An element `a0 + a1 x + a2 x^2` of `Fp[x] / (x^3 - 7)`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct Fp3(pub [Fp; 3]);

impl Fp3 {
    pub const fn new(a0: Fp, a1: Fp, a2: Fp) -> Self {
        Self([a0, a1, a2])
    }

    /// `true` if this element lies in the base field.
    pub fn is_base(&self) -> bool {
        self.0[1] == Fp::ZERO && self.0[2] == Fp::ZERO
    }

    /// The Frobenius map `a -> a^p`: `w^p = FROB_W1 * w` and `(w^2)^p = FROB_W2 * w^2`.
    #[inline]
    fn frobenius(self) -> Self {
        debug_assert_eq!(FROB_W1 * FROB_W2, Fp::ONE);
        Self([self.0[0], self.0[1] * FROB_W1, self.0[2] * FROB_W2])
    }
}

impl From<Fp> for Fp3 {
    #[inline]
    fn from(v: Fp) -> Self {
        Self([v, Fp::ZERO, Fp::ZERO])
    }
}

impl Add for Fp3 {
    type Output = Self;
    #[inline]
    fn add(self, r: Self) -> Self {
        Self([self.0[0] + r.0[0], self.0[1] + r.0[1], self.0[2] + r.0[2]])
    }
}
impl Sub for Fp3 {
    type Output = Self;
    #[inline]
    fn sub(self, r: Self) -> Self {
        Self([self.0[0] - r.0[0], self.0[1] - r.0[1], self.0[2] - r.0[2]])
    }
}
impl Mul for Fp3 {
    type Output = Self;
    #[inline]
    fn mul(self, r: Self) -> Self {
        let [a0, a1, a2] = self.0;
        let [b0, b1, b2] = r.0;
        Self([
            a0 * b0 + W * (a1 * b2 + a2 * b1),
            a0 * b1 + a1 * b0 + W * (a2 * b2),
            a0 * b2 + a1 * b1 + a2 * b0,
        ])
    }
}
impl Neg for Fp3 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        Self([-self.0[0], -self.0[1], -self.0[2]])
    }
}
impl AddAssign for Fp3 {
    #[inline]
    fn add_assign(&mut self, r: Self) {
        *self = *self + r;
    }
}
impl SubAssign for Fp3 {
    #[inline]
    fn sub_assign(&mut self, r: Self) {
        *self = *self - r;
    }
}
impl MulAssign for Fp3 {
    #[inline]
    fn mul_assign(&mut self, r: Self) {
        *self = *self * r;
    }
}

impl FieldElement for Fp3 {
    const ZERO: Self = Self([Fp::ZERO; 3]);
    const ONE: Self = Self([Fp::ONE, Fp::ZERO, Fp::ZERO]);
    const BYTES: usize = 24;

    #[inline]
    fn mul_base(self, b: Fp) -> Self {
        Self([self.0[0] * b, self.0[1] * b, self.0[2] * b])
    }

    /// `a^-1 = a^p a^(p^2) / N(a)`, where the norm `N(a) = a a^p a^(p^2)` lies in `Fp`.
    fn inverse(self) -> Self {
        let f1 = self.frobenius();
        let f2 = f1.frobenius();
        let conj = f1 * f2;
        let norm = (self * conj).0[0];
        conj.mul_base(norm.inverse())
    }

    fn write_bytes(&self, out: &mut Vec<u8>) {
        for c in &self.0 {
            out.extend_from_slice(&c.0.to_le_bytes());
        }
    }

    fn read_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self([
            Fp::read_bytes(bytes.get(..8)?)?,
            Fp::read_bytes(bytes.get(8..16)?)?,
            Fp::read_bytes(bytes.get(16..24)?)?,
        ]))
    }
}

/// Inverts every element with one field inversion (Montgomery's trick). Zeros are not allowed.
pub fn batch_inverse<E: FieldElement>(values: &[E]) -> Vec<E> {
    let mut prefix = Vec::with_capacity(values.len());
    let mut acc = E::ONE;
    for &v in values {
        prefix.push(acc);
        acc *= v;
    }
    let mut inv = acc.inverse();
    let mut out = vec![E::ZERO; values.len()];
    for i in (0..values.len()).rev() {
        out[i] = prefix[i] * inv;
        inv *= values[i];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn base_field_matches_u128_arithmetic() {
        let mut s = 0x1234_5678_9abc_def1u64;
        let edge = [0, 1, 2, P - 1, P - 2, EPSILON, EPSILON + 1, 1 << 63, P >> 1];
        let mut samples: Vec<u64> = edge.to_vec();
        samples.extend((0..400).map(|_| xorshift(&mut s) % P));
        let p = P as u128;
        for &a in &samples {
            for &b in samples.iter().step_by(7) {
                let (fa, fb) = (Fp::new(a), Fp::new(b));
                assert_eq!((fa * fb).0 as u128, (a as u128 * b as u128) % p);
                assert_eq!((fa + fb).0 as u128, (a as u128 + b as u128) % p);
                assert_eq!((fa - fb).0 as u128, (a as u128 + p - b as u128) % p);
            }
            if a != 0 {
                assert_eq!(Fp::new(a) * Fp::new(a).inverse(), Fp::ONE);
            }
        }
        assert_eq!(reduce128(u128::MAX), (u128::MAX % p) as u64);
        assert_eq!(Fp::new(u64::MAX).0, (u64::MAX % P));
        assert_eq!(-Fp::ONE + Fp::ONE, Fp::ZERO);
    }

    #[test]
    fn roots_of_unity_have_the_right_order() {
        for log_n in [1, 4, 16, 32] {
            let w = Fp::two_adic_root(log_n);
            assert_eq!(w.pow(1 << log_n), Fp::ONE);
            assert_ne!(w.pow(1 << (log_n - 1)), Fp::ONE);
        }
        // 7 generates Fp*: it is not a square, not a cube, and not a 5th, 17th, 257th or
        // 65537th power (the odd prime factors of p - 1).
        for q in [2u64, 3, 5, 17, 257, 65537] {
            assert_ne!(GENERATOR.pow((P - 1) / q), Fp::ONE, "q = {q}");
        }
    }

    #[test]
    fn extension_field_is_a_field() {
        let mut s = 0xdead_beef_cafe_f00du64;
        let mut r = || Fp::new(xorshift(&mut s));
        for _ in 0..200 {
            let a = Fp3::new(r(), r(), r());
            let b = Fp3::new(r(), r(), r());
            let c = Fp3::new(r(), r(), r());
            assert_eq!(a * a.inverse(), Fp3::ONE);
            assert_eq!(a * (b + c), a * b + a * c);
            assert_eq!((a * b) * c, a * (b * c));
            // Frobenius is the p-th power map and fixes the base field.
            assert_eq!(a.frobenius().frobenius().frobenius(), a);
            assert_eq!(a.frobenius() * b.frobenius(), (a * b).frobenius());
        }
        // x^3 = 7.
        let x = Fp3::new(Fp::ZERO, Fp::ONE, Fp::ZERO);
        assert_eq!(x * x * x, Fp3::from(Fp::new(7)));
        let vals: Vec<Fp3> = (1..20u64)
            .map(|i| Fp3::new(Fp::new(i), Fp::new(i * i), Fp::new(3)))
            .collect();
        for (v, inv) in vals.iter().zip(batch_inverse(&vals)) {
            assert_eq!(*v * inv, Fp3::ONE);
        }
    }

    #[test]
    fn decoding_refuses_non_canonical_values() {
        assert_eq!(Fp::read_bytes(&P.to_le_bytes()), None);
        assert_eq!(Fp::read_bytes(&(P - 1).to_le_bytes()), Some(Fp(P - 1)));
        let mut out = Vec::new();
        Fp3::new(Fp(1), Fp(2), Fp(3)).write_bytes(&mut out);
        assert_eq!(Fp3::read_bytes(&out), Some(Fp3::new(Fp(1), Fp(2), Fp(3))));
    }

    fn pow_fp3_u128(mut base: Fp3, mut exp: u128) -> Fp3 {
        let mut acc = Fp3::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc *= base;
            }
            base = base.square();
            exp >>= 1;
        }
        acc
    }

    #[test]
    fn frobenius_constants_and_two_adic_table_match_algebraic_definitions() {
        // Verify `FROB_W1 == w^(p - 1)` and `FROB_W2 == w^(2(p - 1))` in `GF(p^3)`:
        let w = Fp3::new(Fp::ZERO, Fp::ONE, Fp::ZERO);
        let w_p_minus_1 = w.pow(P - 1);
        let w_2_p_minus_1 = pow_fp3_u128(w, 2 * (P as u128 - 1));
        assert_eq!(w_p_minus_1, Fp3::from(FROB_W1));
        assert_eq!(w_2_p_minus_1, Fp3::from(FROB_W2));
        assert_eq!(w_p_minus_1.square(), Fp3::from(FROB_W2));
        assert_eq!(FROB_W1 + FROB_W2 + Fp::ONE, Fp::ZERO);

        // Verify `frobenius()` equals exact `a^p` and `frobenius().frobenius()` equals `a^(p^2)`:
        let a = Fp3::new(Fp::new(42), Fp::new(1337), Fp::new(P - 99));
        assert_eq!(a.frobenius(), pow_fp3_u128(a, P as u128));
        assert_eq!(
            a.frobenius().frobenius(),
            pow_fp3_u128(pow_fp3_u128(a, P as u128), P as u128)
        );

        // Also verify the analogous Frobenius identity over `Fp[u] / (u^3 - u - 1)` (`GF(p^3)`):
        let mul_trinomial = |x: [Fp; 3], y: [Fp; 3]| -> [Fp; 3] {
            // u^3 = u + 1, u^4 = u^2 + u
            let c0 = x[0] * y[0];
            let c1 = x[0] * y[1] + x[1] * y[0];
            let c2 = x[0] * y[2] + x[1] * y[1] + x[2] * y[0];
            let c3 = x[1] * y[2] + x[2] * y[1];
            let c4 = x[2] * y[2];
            [c0 + c3, c1 + c3 + c4, c2 + c4]
        };
        let pow_trinomial = |mut base: [Fp; 3], mut exp: u128| -> [Fp; 3] {
            let mut acc = [Fp::ONE, Fp::ZERO, Fp::ZERO];
            while exp > 0 {
                if exp & 1 == 1 {
                    acc = mul_trinomial(acc, base);
                }
                base = mul_trinomial(base, base);
                exp >>= 1;
            }
            acc
        };
        let u = [Fp::ZERO, Fp::ONE, Fp::ZERO];
        let u_frob1 = pow_trinomial(u, P as u128 - 1);
        let u_frob2 = pow_trinomial(u, 2 * (P as u128 - 1));
        assert_eq!(mul_trinomial(u_frob1, u_frob1), u_frob2);
        // u^(1 + p + p^2) lies in Fp (norm of u is 1 since constant term of u^3 - u - 1 is -1):
        let u_p = mul_trinomial(u, u_frob1);
        let u_p2 = pow_trinomial(u_p, P as u128);
        assert_eq!(
            mul_trinomial(mul_trinomial(u, u_p), u_p2),
            [Fp::ONE, Fp::ZERO, Fp::ZERO]
        );

        // Verify all 33 `TWO_ADIC_ROOTS` match direct `GENERATOR.pow(...)`:
        let base_root = GENERATOR.pow((P - 1) >> TWO_ADICITY);
        for log_n in 0..=TWO_ADICITY {
            let expected = base_root.pow(1u64 << (TWO_ADICITY - log_n));
            assert_eq!(TWO_ADIC_ROOTS[log_n as usize], expected);
            assert_eq!(Fp::two_adic_root(log_n), expected);
        }
    }
}
