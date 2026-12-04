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

//! Polynomials over power-of-two domains: number-theoretic transforms, coset evaluation and
//! interpolation. Twiddles are base-field roots of unity; the transforms are linear over `Fp`,
//! so they work unchanged on extension-field vectors.

pub use crate::field::TWO_ADIC_ROOTS;
use crate::field::{FieldElement, Fp};

fn bit_reverse<E>(a: &mut [E]) {
    let n = a.len();
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            a.swap(i, j);
        }
    }
}

/// In place: coefficients -> evaluations at `root^0, root^1, ...` (`root` of order `a.len()`).
pub fn ntt<E: FieldElement>(a: &mut [E], root: Fp) {
    let n = a.len();
    assert!(n.is_power_of_two());
    bit_reverse(a);
    let mut len = 2;
    while len <= n {
        let w_len = root.pow((n / len) as u64);
        let half = len / 2;
        if half <= 64 {
            let mut tw_stack = [Fp::ONE; 64];
            let mut w = Fp::ONE;
            for slot in &mut tw_stack[..half] {
                *slot = w;
                w *= w_len;
            }
            let twiddles = &tw_stack[..half];
            for chunk in a.chunks_mut(len) {
                let (lo, hi) = chunk.split_at_mut(half);
                for ((x, y), &tw) in lo.iter_mut().zip(hi.iter_mut()).zip(twiddles) {
                    let t = y.mul_base(tw);
                    let u = *x;
                    *x = u + t;
                    *y = u - t;
                }
            }
        } else {
            let mut twiddles = Vec::with_capacity(half);
            let mut w = Fp::ONE;
            for _ in 0..half {
                twiddles.push(w);
                w *= w_len;
            }
            for chunk in a.chunks_mut(len) {
                let (lo, hi) = chunk.split_at_mut(half);
                for ((x, y), &tw) in lo.iter_mut().zip(hi.iter_mut()).zip(&twiddles) {
                    let t = y.mul_base(tw);
                    let u = *x;
                    *x = u + t;
                    *y = u - t;
                }
            }
        }
        len <<= 1;
    }
}

/// In place: evaluations at the powers of `root` -> coefficients.
pub fn intt<E: FieldElement>(a: &mut [E], root: Fp) {
    ntt(a, root.inverse());
    let n_inv = Fp::new(a.len() as u64).inverse();
    for x in a.iter_mut() {
        *x = x.mul_base(n_inv);
    }
}

/// The subgroup root of unity of order `n` (a power of two).
#[inline]
pub fn domain_root(n: usize) -> Fp {
    debug_assert!(n.is_power_of_two());
    TWO_ADIC_ROOTS[n.trailing_zeros() as usize]
}

/// Evaluates `coeffs` (degree < `size`) on the coset `offset * <w_size>`.
pub fn coset_evaluate<E: FieldElement>(coeffs: &[E], offset: Fp, size: usize) -> Vec<E> {
    assert!(coeffs.len() <= size);
    let mut out = vec![E::ZERO; size];
    let mut s = Fp::ONE;
    for (o, &c) in out.iter_mut().zip(coeffs) {
        *o = c.mul_base(s);
        s *= offset;
    }
    ntt(&mut out, domain_root(size));
    out
}

/// Interpolates evaluations on the coset `offset * <w_n>` into `n` coefficients.
pub fn coset_interpolate<E: FieldElement>(evals: &[E], offset: Fp) -> Vec<E> {
    let mut out = evals.to_vec();
    intt(&mut out, domain_root(evals.len()));
    let inv = offset.inverse();
    let mut s = Fp::ONE;
    for c in out.iter_mut() {
        *c = c.mul_base(s);
        s *= inv;
    }
    out
}

/// Horner evaluation of a base-field polynomial at an extension (or base) point.
pub fn eval_base<E: FieldElement>(coeffs: &[Fp], x: E) -> E {
    coeffs
        .iter()
        .rev()
        .fold(E::ZERO, |acc, &c| acc * x + E::from(c))
}

/// Horner evaluation of a polynomial at a point of the same field.
pub fn eval<E: FieldElement>(coeffs: &[E], x: E) -> E {
    coeffs.iter().rev().fold(E::ZERO, |acc, &c| acc * x + c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{Fp3, GENERATOR};

    #[test]
    fn transforms_match_direct_evaluation() {
        let coeffs: Vec<Fp> = (0..16u64).map(|i| Fp::new(i * i + 3)).collect();
        let root = domain_root(16);
        let mut evals = coeffs.clone();
        ntt(&mut evals, root);
        for (i, e) in evals.iter().enumerate() {
            assert_eq!(*e, eval_base(&coeffs, root.pow(i as u64)));
        }
        intt(&mut evals, root);
        assert_eq!(evals, coeffs);

        // Coset low-degree extension and back, over the extension field.
        let ext: Vec<Fp3> = (0..8u64)
            .map(|i| Fp3::new(Fp::new(i), Fp::new(2 * i + 1), Fp::new(9)))
            .collect();
        let lde = coset_evaluate(&ext, GENERATOR, 64);
        let w = domain_root(64);
        for (i, e) in lde.iter().enumerate().step_by(5) {
            let x = Fp3::from(GENERATOR * w.pow(i as u64));
            assert_eq!(*e, eval(&ext, x));
        }
        let back = coset_interpolate(&lde, GENERATOR);
        assert_eq!(&back[..8], &ext[..]);
        assert!(back[8..].iter().all(|c| *c == Fp3::ZERO));
    }
}
